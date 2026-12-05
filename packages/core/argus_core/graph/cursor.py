"""Timeline cursors (Phase 15). A cursor is a POSITION in one ordered section of one timeline query, nothing more.

  * It is NOT a snapshot handle and NOT a capability: authorization is checked on every request exactly as without a cursor. It is not
    secret and not signed; it carries a short checksum so corruption and casual edits are rejected, but anyone allowed to read the case
    can construct a valid one for a position of their choice. That is harmless: a position only selects where to read inside the same
    case and the same query.
  * It is bound to the case and to the query (evidence filter, time bounds, history flag, section, timeline rule version). Reusing it for
    another case or another query is refused, with one generic message (no oracle about which part differed).
  * Everything is validated strictly (size, alphabet, JSON shape, exact keys, exact value formats) before it is used; nothing in it ever
    reaches SQL except as a bound parameter after those checks.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re

from ..errors import ValidationError
from .timeline import TIMELINE_RULE

MAX_CURSOR_CHARS = 700
_ALPHABET = re.compile(r"^[A-Za-z0-9_\-]+\.[0-9a-f]{16}$")
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INTERP = ("ambiguous_no_timezone", "no_time_attributed", "uninterpretable")
SECTIONS = ("entries", "unanchored")
_BAD = "invalid or mismatched cursor"


def query_digest(section: str, evidence_id, start, end, include_history: bool) -> str:
    body = json.dumps([TIMELINE_RULE["version"], section, evidence_id, start, end, bool(include_history)], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()[:32]


def _check_pos(section: str, pos) -> tuple:
    if section == "entries":
        if isinstance(pos, list) and len(pos) == 2 and all(isinstance(x, str) for x in pos) and _UTC.match(pos[0]) and _ID.match(pos[1]):
            return tuple(pos)
    elif isinstance(pos, list) and len(pos) == 3 and all(isinstance(x, str) for x in pos) and _ID.match(pos[0]) \
            and pos[1] in _INTERP and _ID.match(pos[2]):
        return tuple(pos)
    raise ValidationError(_BAD)


def encode(case_id: str, section: str, digest: str, pos) -> str:
    _check_pos(section, list(pos))
    body = json.dumps({"v": 1, "c": case_id, "q": digest, "s": section, "p": list(pos)}, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(body).decode().rstrip("=") + "." + hashlib.sha256(body).hexdigest()[:16]


def decode(token: str, *, case_id: str, section: str, digest: str) -> tuple:
    """The position encoded in `token`, or ValidationError (generic message) when it is malformed, altered, or for another case/query."""
    if not isinstance(token, str) or len(token) > MAX_CURSOR_CHARS or not _ALPHABET.match(token):
        raise ValidationError(_BAD)
    raw, check = token.rsplit(".", 1)
    try:
        body = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if hashlib.sha256(body).hexdigest()[:16] != check:
            raise ValueError
        doc = json.loads(body.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise ValidationError(_BAD) from None
    if not isinstance(doc, dict) or set(doc) != {"v", "c", "q", "s", "p"} or doc["v"] != 1:
        raise ValidationError(_BAD)
    if doc["c"] != case_id or doc["q"] != digest or doc["s"] != section:
        raise ValidationError(_BAD)
    return _check_pos(section, doc["p"])
