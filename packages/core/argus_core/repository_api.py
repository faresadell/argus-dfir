"""The persistence contract the service depends on.

Implementations: `SqliteRepository` (development and tests) and `PostgresRepository` (target
production backend; see docs/spec/POSTGRES.md for its verification status).

Every write method returns the chain entries it appended as (chain_name, seq, entry_hash) after
its transaction committed, so the caller can record them with an anchor backend.
"""
from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from .hashchain import ChainEntry
from .models import Case, CustodyEvent, EvidenceRecord

Appended = list[tuple[str, int, str]]


@runtime_checkable
class EvidenceRepository(Protocol):
    def create_case(self, case: Case) -> Appended: ...

    def register_evidence(self, rec: EvidenceRecord) -> Appended: ...

    def record_verification(self, *, evidence_id: str, expected: str, computed: Optional[str], result: str,
                            context: str, actor: str, at: str, detail: str, quarantine: bool) -> Appended: ...

    def append_audit(self, at: str, actor: str, action: str, object_type: str, object_id: str,
                     details: dict) -> Appended: ...

    def get_case(self, case_id: str) -> Case: ...

    def get_evidence(self, evidence_id: str) -> EvidenceRecord: ...

    def custody_events(self, evidence_id: str) -> list[CustodyEvent]: ...

    def custody_chain(self, evidence_id: str) -> list[ChainEntry]: ...

    def audit_chain(self) -> list[ChainEntry]: ...

    def integrity_checks(self, evidence_id: str) -> list[dict]: ...
