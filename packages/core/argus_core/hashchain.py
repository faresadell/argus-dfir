"""Append-only hash chain used by the audit log and chain of custody.

Each entry commits to the previous entry's hash, its sequence number and a canonical
JSON encoding of its payload. Any edit, deletion, reordering or insertion breaks verification.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Optional

GENESIS = "0" * 64


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_entry_hash(seq: int, prev_hash: str, payload: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(str(seq).encode("ascii"))
    h.update(b"\x00")
    h.update(prev_hash.encode("ascii"))
    h.update(b"\x00")
    h.update(canonical_json(payload))
    return h.hexdigest()


@dataclass(frozen=True)
class ChainEntry:
    seq: int
    prev_hash: str
    payload: dict[str, Any]
    entry_hash: str


def make_entry(prev: Optional[ChainEntry], payload: dict[str, Any]) -> ChainEntry:
    seq = 1 if prev is None else prev.seq + 1
    prev_hash = GENESIS if prev is None else prev.entry_hash
    return ChainEntry(seq, prev_hash, payload, compute_entry_hash(seq, prev_hash, payload))


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    broken_at_seq: Optional[int] = None
    reason: Optional[str] = None


def verify_chain(entries: Iterable[ChainEntry]) -> VerifyResult:
    expected_seq = 1
    expected_prev = GENESIS
    checked = 0
    for e in entries:
        if e.seq != expected_seq:
            return VerifyResult(False, checked, e.seq, f"expected seq {expected_seq}, got {e.seq}")
        if e.prev_hash != expected_prev:
            return VerifyResult(False, checked, e.seq, "prev_hash does not match previous entry")
        if compute_entry_hash(e.seq, e.prev_hash, e.payload) != e.entry_hash:
            return VerifyResult(False, checked, e.seq, "entry_hash does not match content")
        expected_prev = e.entry_hash
        expected_seq += 1
        checked += 1
    return VerifyResult(True, checked)
