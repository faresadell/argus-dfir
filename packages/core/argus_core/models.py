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


@dataclass(frozen=True)
class AnalysisRun:
    """One execution of one tool on one evidence item. Provenance is recorded exactly as it happened."""
    id: str
    case_id: str
    evidence_id: str
    tool: str
    tool_version: str
    tool_path: str
    adapter_version: str
    status: str  # completed | failed | timeout | output_limit | killed | invalid_integrity
    requested_by: str
    started_at: str
    finished_at: str
    evidence_sha256_before: str
    evidence_sha256_after: str
    command: list[str]
    exit_code: Optional[int]
    detected_type: dict[str, Any]
    limits: dict[str, Any]
    stderr_excerpt: str = ""
    error: str = ""
    raw_output_sha256: Optional[str] = None
    observation_count: int = 0
    truncated: bool = False


@dataclass(frozen=True)
class Observation:
    """A value a tool reported, stored verbatim (value is JSON text). It is what the tool said, not a conclusion."""
    id: str
    run_id: str
    case_id: str
    evidence_id: str
    kind: str
    key: str
    value: str
    created_at: str


@dataclass(frozen=True)
class Finding:
    """An analyst statement. `classification` is chosen by its author: observation | hypothesis."""
    id: str
    case_id: str
    title: str
    description: str
    classification: str
    author: str
    created_at: str
    observation_ids: tuple = ()


@dataclass(frozen=True)
class FindingReview:
    id: str
    finding_id: str
    reviewer: str
    decision: str  # confirmed | rejected
    comment: str
    at: str


@dataclass(frozen=True)
class ReportRecord:
    id: str
    case_id: str
    generated_by: str
    generated_at: str
    content_json: str
    content_sha256: str


def finding_status(finding: Finding, reviews: list) -> str:
    """verified: an author-classified observation that cites tool observations AND was confirmed by a different
    reviewer (latest review wins). hypothesis: never verified, whatever the reviews say."""
    if finding.classification == "hypothesis":
        return "hypothesis"
    if not finding.observation_ids or not reviews:
        return "unreviewed"
    last = reviews[-1]
    if last.reviewer == finding.author:
        return "unreviewed"
    return "verified" if last.decision == "confirmed" else "rejected"


@dataclass(frozen=True)
class UserRecord:
    """Current state of a user, derived from the append-only auth_user_events (last relevant event wins).
    `password_hash` is a credential verifier: never log it, never return it from an API."""
    subject_id: str
    username: str
    roles: tuple
    password_hash: str = field(repr=False)
    disabled: bool
    last_event_id: int
    created_at: str


@dataclass(frozen=True)
class SessionRecord:
    token_hash: str
    subject_id: str
    issued_at: str
    expires_at: str
    event_watermark: int
    revoked: bool = False


# ---- durable analysis jobs (migration 0004) ---------------------------------------------------------------------
# A job's state is the LAST event in the append-only analysis_job_events. Allowed transitions are enforced by the
# repository inside the same transaction that appends the event.
JOB_STATES = ("queued", "running", "heartbeat", "cancel_requested", "cancelled", "succeeded", "failed")
JOB_TERMINAL = frozenset({"cancelled", "succeeded", "failed"})
JOB_ACTIVE = frozenset({"running", "heartbeat", "cancel_requested"})   # a worker holds (or held) a lease
JOB_TRANSITIONS = {
    None: frozenset({"queued"}),
    "queued": frozenset({"running", "cancelled"}),
    "running": frozenset({"heartbeat", "cancel_requested", "succeeded", "failed", "cancelled", "queued"}),
    "heartbeat": frozenset({"heartbeat", "cancel_requested", "succeeded", "failed", "cancelled", "queued"}),
    "cancel_requested": frozenset({"cancelled", "failed", "succeeded"}),
    "cancelled": frozenset(), "succeeded": frozenset(), "failed": frozenset(),
}


def job_state_group(state: str) -> str:
    """Public status shown by the API: queued | running | cancelling | succeeded | failed | cancelled."""
    return {"queued": "queued", "running": "running", "heartbeat": "running", "cancel_requested": "cancelling",
            "cancelled": "cancelled", "succeeded": "succeeded", "failed": "failed"}[state]


@dataclass(frozen=True)
class AnalysisJob:
    """Immutable request. Clients choose only evidence and tool; profile, limits and image come from the server."""
    id: str
    case_id: str
    evidence_id: str
    tool: str
    profile: str
    requested_by: str
    created_at: str
    max_attempts: int = 3
    partition_artifact_id: Optional[str] = None   # Phase 12: set only for jobs that analyse one partition of a disk image


@dataclass(frozen=True)
class JobView:
    """A job plus the state derived from its latest event."""
    job: AnalysisJob
    state: str
    attempt: int
    worker: Optional[str]
    lease_expires_at: Optional[str]
    available_at: Optional[str]
    run_id: Optional[str]
    updated_at: str
    detail: dict

    @property
    def status(self) -> str:
        return job_state_group(self.state)


@dataclass(frozen=True)
class RunProvenance:
    """How a run was executed: which job, worker, attempt, isolation backend and image digest."""
    run_id: str
    job_id: str
    worker: str
    attempt: int
    backend: str
    rootfs_sha256: str
    profile: str
    isolation: dict


@dataclass(frozen=True)
class RawOutput:
    """Untrusted raw tool output kept as-is in a separate store; observations are derived from it, never the reverse."""
    run_id: str
    stream: str      # stdout | stderr | stdout_crosscheck (Phase 13: second, independent execution)
    relpath: str
    size_bytes: int
    sha256: str
    truncated: bool


def retry_delay(attempt: int, base_s: int = 15, cap_s: int = 900) -> int:
    """Exponential back-off before a job is offered again: base, 2*base, 4*base ... capped."""
    return min(cap_s, base_s * (2 ** max(0, attempt - 1)))
