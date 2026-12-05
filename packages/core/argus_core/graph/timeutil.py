"""Timestamp handling. The rules (documented in docs/spec/GRAPH.md, "Normalization rules"):

  * The original text is ALWAYS kept. Nothing is rewritten in place.
  * A UTC value is produced ONLY when the source states the offset (a "Z" suffix or +HH:MM/-HH:MM), or a companion field of the same
    record states it (basis "companion_offset", e.g. EXIF OffsetTimeOriginal for DateTimeOriginal).
  * A timestamp without any offset is local time of UNKNOWN zone: utc is None, basis "no_timezone". It is never assumed to be UTC or
    to be the examiner's/host's zone.
  * basis "epoch_utc" (schema 2): the source value is a count of seconds since the POSIX epoch, which IS an absolute instant by the definition
    of the format (ext2/3/4 inode times). It is used only by normalizers whose format defines the value that way; text without an offset never gets it.
  * Anything that is not a valid calendar date-time (EXIF writes 0000:00:00 00:00:00 for "unknown") is "unparseable": utc None.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

BASES = ("explicit_offset", "companion_offset", "epoch_utc", "no_timezone", "unparseable")
_TS = re.compile(r"^(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6})\d*)?\s*(Z|[+-]\d{2}:?\d{2})?$")
_OFF = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


@dataclass(frozen=True)
class TimeValue:
    original: str
    utc: Optional[str]          # 'YYYY-MM-DDTHH:MM:SS.ffffffZ' or None
    basis: str                  # one of BASES
    field: str = ""             # the source field name, when known
    offset_minutes: Optional[int] = None

    def as_dict(self) -> dict:
        d = {"original": self.original, "utc": self.utc, "basis": self.basis}
        if self.field:
            d["field"] = self.field
        if self.offset_minutes is not None:
            d["offset_minutes"] = self.offset_minutes
        return d

    @property
    def anchored(self) -> bool:
        return self.utc is not None


def parse_offset(text: str) -> Optional[int]:
    """'+02:00' / '-0530' / 'Z' -> minutes east of UTC; anything else -> None (never guessed)."""
    if not isinstance(text, str):
        return None
    if text.strip() == "Z":
        return 0
    m = _OFF.match(text.strip())
    if not m:
        return None
    hh, mm = int(m.group(2)), int(m.group(3))
    if hh > 14 or mm > 59:
        return None
    return (hh * 60 + mm) * (1 if m.group(1) == "+" else -1)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_timestamp(text: object, *, field: str = "", companion_offset: Optional[str] = None) -> TimeValue:
    if not isinstance(text, str):
        return TimeValue(str(text), None, "unparseable", field)
    m = _TS.match(text.strip())
    if not m:
        return TimeValue(text, None, "unparseable", field)
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = int((m.group(7) or "0").ljust(6, "0"))
    try:
        naive = datetime(y, mo, d, h, mi, s, frac)
    except ValueError:
        return TimeValue(text, None, "unparseable", field)
    own = m.group(8)
    if own:
        off = parse_offset(own)
        if off is None:
            return TimeValue(text, None, "unparseable", field)
        basis = "explicit_offset"
    elif companion_offset is not None:
        off = parse_offset(companion_offset)
        if off is None:
            return TimeValue(text, None, "no_timezone", field)   # an unreadable companion is not evidence of any offset
        basis = "companion_offset"
    else:
        return TimeValue(text, None, "no_timezone", field)
    aware = naive.replace(tzinfo=timezone(timedelta(minutes=off)))
    return TimeValue(text, _fmt(aware), basis, field, off)
