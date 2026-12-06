"""Decides what an ESE database is from its tables and summarises the kinds ARGUS reads (SRUM, WebCache); any other database comes back as
kind 'unrecognised' with its tables listed. PURE: bytes in, summary out."""
from __future__ import annotations

from . import ese, srum, webcache


def parse(data: bytes) -> dict:
    db = ese.Database(data)
    if webcache.is_webcache(db):
        return webcache.summarize(db)
    return srum.summarize(db)
