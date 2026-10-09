from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class Case:
    id: str
    name: str
    description: str
    created_by: str
    created_at: str


@dataclass(frozen=True)
class EvidenceRecord:
    id: str
    case_id: str
    original_filename: str
    storage_relpath: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    source_description: str
    acquisition: dict[str, Any]
    uploaded_by: str
    uploaded_at: str
    state: str  # available | quarantined


@dataclass(frozen=True)
class CustodyEvent:
    evidence_id: str
    seq: int
    at: str
    actor: str
    action: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class IntegrityResult:
    evidence_id: str
    result: str  # match | mismatch | missing | error
    expected_sha256: str
    computed_sha256: Optional[str]
    context: str
    at: str
    state_after: str
    detail: str = ""


@dataclass(frozen=True)
class ChainReport:
    chain: str
    ok: bool
    checked: int
    anchored_entries: int
    broken_at_seq: Optional[int] = None
    reason: Optional[str] = None
    notes: list[str] = field(default_factory=list)
