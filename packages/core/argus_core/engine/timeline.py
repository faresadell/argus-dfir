"""Timeline event model and timestamp normalisation.

An event records WHEN something happened according to a piece of evidence, never when ARGUS read it. Rules enforced in code:
  * no timestamp in the artifact -> no event (`TimestampError`); the caller records a plain observation instead. Nothing here defaults to "now";
  * the timestamp as found (`source_timestamp`) is kept verbatim next to the normalised UTC value (`normalized_utc`);
  * a timestamp without a stated offset is NOT assumed to be UTC: `normalized_utc` is null (the event is "unplaced") unless the caller explicitly
    supplies `assume_tz`, in which case the basis is recorded as `assumed:<tz>` and the event is flagged `uncertain`;
  * precision (year..microsecond) is recorded and never inflated (a date-only value stays day precision);
  * every event cites at least one evidence reference (with the recorded sha256 as its integrity reference when known).
`event_id` is deterministic (content hash) so the same fact reported twice - by two tasks, two runs, two agents - is one event."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from ..errors import ValidationError

PRECISIONS = ("year", "month", "day", "hour", "minute", "second", "millisecond", "microsecond")
TZ_BASES = ("utc", "offset", "unknown")           # or "assumed:<tz>"
EPOCH_MIN, EPOCH_MAX = 0, 4102444800              # 1970-01-01 .. 2100-01-01: outside this a number is not treated as a timestamp
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?)?\s*(Z|[+-]\d{2}(?::?\d{2})?)?$")
_PDF = re.compile(r"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:(Z)|([+-])(\d{2})(?:'?(\d{2})'?)?)?$")


class TimestampError(ValidationError):
    """The value is not a usable timestamp; do not create an event from it."""


def _offset(sign: str, hh: str, mm: Optional[str]) -> int:
    total = int(hh) * 60 + int(mm or 0)
    if int(hh) > 23 or int(mm or 0) > 59:
        raise TimestampError("timezone offset out of range")
    return total if sign == "+" else -total


def _build(parts: list, tzinfo, off_min: Optional[int], basis: str, raw: str, prec: str, notes: list, assume: Optional[str]) -> dict:
    y, mo, d, h, mi, s, us = parts
    try:
        naive = datetime(y, mo, d, h, mi, s, us)
    except ValueError as e:
        raise TimestampError(f"not a valid calendar date/time: {e}")
    out: dict = {"source_timestamp": raw, "precision": prec, "timezone_basis": basis, "offset_minutes": off_min, "uncertain": False, "notes": notes}
    if off_min is not None:
        utc = naive - timedelta(minutes=off_min)
        out["normalized_utc"] = _iso(utc, prec)
    elif assume is not None:
        out["normalized_utc"] = _iso(naive, prec)
        out.update(timezone_basis=f"assumed:{assume}", uncertain=True)
        notes.append(f"no UTC offset in the evidence; {assume} was assumed by the caller")
    else:
        out["normalized_utc"] = None
        notes.append("no UTC offset in the evidence: the instant cannot be placed on the UTC timeline without an assumption")
    return out


def _iso(dt: datetime, prec: str) -> str:
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if prec == "millisecond":
        base += f".{dt.microsecond // 1000:03d}"
    elif prec == "microsecond":
        base += f".{dt.microsecond:06d}"
    return base + "Z"


def parse_timestamp(raw: Any, *, kind: str = "iso", assume_utc: bool = False) -> dict:
    """kind: 'iso' (ISO-8601 / RFC 3339 style), 'pdf' (PDF date `D:YYYYMMDDHHmmSSOHH'mm'`), 'epoch_seconds' (integer or fractional seconds since 1970 UTC).
    `assume_utc=True` is the ONLY assumption available and must be chosen by the caller for a value that carries no offset."""
    assume = "UTC" if assume_utc else None
    if kind == "epoch_seconds":
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw != raw or not EPOCH_MIN <= raw <= EPOCH_MAX:
            raise TimestampError("epoch seconds outside 1970..2100 or not a number")
        dt = datetime(1970, 1, 1) + timedelta(seconds=float(raw))
        prec = "second" if float(raw).is_integer() else "microsecond"
        return {"source_timestamp": str(raw), "normalized_utc": _iso(dt, prec), "precision": prec, "timezone_basis": "utc", "offset_minutes": 0,
                "uncertain": False, "notes": ["Unix epoch seconds are UTC by definition"]}
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 64:
        raise TimestampError("timestamp must be a non-empty string")
    s = raw.strip()
    if kind == "pdf":
        m = _PDF.match(s)
        if not m:
            raise TimestampError("not a PDF date string")
        y, mo, d, h, mi, sec, z, sign, oh, om = m.groups()
        nums = [int(y), int(mo or 1), int(d or 1), int(h or 0), int(mi or 0), int(sec or 0), 0]
        prec = ["year", "month", "day", "hour", "minute", "second"][sum(1 for x in (mo, d, h, mi, sec) if x)]
        if z:
            return _build(nums, None, 0, "utc", raw, prec, [], assume)
        if sign:
            return _build(nums, None, _offset(sign, oh, om), "offset", raw, prec, [], assume)
        return _build(nums, None, None, "unknown", raw, prec, [], assume)
    if kind != "iso":
        raise TimestampError(f"unknown timestamp kind {kind!r}")
    m = _ISO.match(s)
    if not m:
        raise TimestampError("not an ISO-8601 timestamp")
    y, mo, d, h, mi, sec, frac, tz = m.groups()
    prec = "day" if h is None else "minute" if sec is None else "second" if frac is None else ("millisecond" if len(frac) <= 3 else "microsecond")
    us = int((frac or "0").ljust(6, "0")[:6])
    nums = [int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(sec or 0), us]
    if tz is None:
        return _build(nums, None, None, "unknown", raw, prec, [], assume)
    if tz == "Z":
        return _build(nums, None, 0, "utc", raw, prec, [], assume)
    t = tz.replace(":", "")
    return _build(nums, None, _offset(t[0], t[1:3], t[3:5] or None), "offset", raw, prec, [], assume)


@dataclass
class TimelineEvent:
    kind: str                                   # e.g. "pdf.created", "file.modified"
    description: str
    source_timestamp: str
    normalized_utc: Optional[str]
    precision: str
    timezone_basis: str
    offset_minutes: Optional[int]
    uncertain: bool
    basis: list = field(default_factory=list)   # [EvidenceRef] mandatory (integrity reference = EvidenceRef.sha256 when known)
    source_field: str = ""                      # where in the artifact it was read, e.g. "Info:CreationDate"
    notes: list = field(default_factory=list)
    data: dict = field(default_factory=dict)

    @property
    def placed(self) -> bool:
        return self.normalized_utc is not None

    def event_id(self) -> str:
        # the KIND and wording are labels, not the fact: the same instant read from the same field of the same evidence is one event, whichever
        # agent (or the graph) reports it
        key = {"t": self.normalized_utc or self.source_timestamp, "tz": self.timezone_basis, "field": self.source_field,
               "evidence": sorted((b.evidence_id, b.sha256 or "", b.locator or "") for b in self.basis)}
        return hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]

    def as_dict(self) -> dict:
        return {"event_id": self.event_id(), "kind": self.kind, "description": self.description, "source_timestamp": self.source_timestamp,
                "normalized_utc": self.normalized_utc, "precision": self.precision, "timezone_basis": self.timezone_basis,
                "offset_minutes": self.offset_minutes, "uncertain": self.uncertain, "placed": self.placed,
                "basis": [b.as_dict() for b in self.basis], "source_field": self.source_field, "notes": list(self.notes), "data": self.data}


def make_event(kind: str, description: str, raw: Any, *, ts_kind: str, basis: Iterable, source_field: str = "", assume_utc: bool = False,
               data: Optional[dict] = None) -> TimelineEvent:
    basis = list(basis)
    if not basis:
        raise ValidationError("a timeline event must cite the evidence it was read from")
    if not isinstance(kind, str) or not re.match(r"^[a-z][a-z0-9_.]{1,63}$", kind):
        raise ValidationError("bad timeline event kind")
    if not isinstance(description, str) or not description.strip() or len(description) > 500:
        raise ValidationError("timeline event description must be 1..500 characters")
    p = parse_timestamp(raw, kind=ts_kind, assume_utc=assume_utc)
    return TimelineEvent(kind, description, p["source_timestamp"], p["normalized_utc"], p["precision"], p["timezone_basis"], p["offset_minutes"],
                         p["uncertain"], basis, source_field, p["notes"], data or {})


GRAPH_BASIS = {"explicit_offset": "offset", "companion_offset": "offset", "epoch_utc": "utc", "no_timezone": "unknown"}
_NORM = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$")


def event_from_graph_time(kind: str, description: str, time: dict, *, basis: Iterable, data: Optional[dict] = None) -> TimelineEvent:
    """An event from the evidence graph's ALREADY NORMALISED time block `{original, utc|None, basis, field?, offset_minutes?}` (graph/timeutil.py).
    The graph's rules are kept as they are: `no_timezone` stays unplaced, `unparseable` yields no event (TimestampError), nothing is re-guessed."""
    basis = list(basis)
    if not basis:
        raise ValidationError("a timeline event must cite the evidence it was read from")
    if not isinstance(time, dict) or not isinstance(time.get("original"), str) or not time["original"].strip():
        raise TimestampError("the artifact has no timestamp text")
    gb, utc, off = time.get("basis"), time.get("utc"), time.get("offset_minutes")
    if gb == "unparseable" or gb not in GRAPH_BASIS:
        raise TimestampError(f"the timestamp is {gb or 'not usable'}")
    if gb == "no_timezone":
        if utc is not None:
            raise ValidationError("a timestamp without a stated zone must not carry a UTC value")
        tzb, prec = "unknown", "second"
        norm = None
        notes = ["no UTC offset in the evidence: the instant cannot be placed on the UTC timeline without an assumption"]
    else:
        m = _NORM.match(utc or "")
        if not m:
            raise ValidationError("the graph timestamp has no valid UTC value")
        try:
            y, mo, d, h, mi, sec = (int(x) for x in m.groups()[:6])
            datetime(y, mo, d, h, mi, sec)
        except ValueError as e:
            raise ValidationError(f"the graph timestamp is not a valid date: {e}")
        frac = m.group(7)
        prec = "second" if not frac or int(frac) == 0 else ("millisecond" if int(frac.ljust(6, "0")) % 1000 == 0 else "microsecond")
        norm = utc if prec != "second" else re.sub(r"\.\d+Z$", "Z", utc or "")
        tzb = "utc" if gb == "epoch_utc" or off == 0 else "offset"
        notes = ["precision is derived from the graph's normalised value; the source's own precision is not recorded there"]
    if not isinstance(kind, str) or not re.match(r"^[a-z][a-z0-9_.]{1,63}$", kind):
        raise ValidationError("bad timeline event kind")
    return TimelineEvent(kind, description[:500], time["original"], norm, prec, tzb, off if gb != "no_timezone" else None, False, basis,
                         time.get("field") or "", notes, data or {})
