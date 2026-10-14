"""Request and response models. Requests: strict types, unknown fields refused. Responses are ALLOWLISTS: a field the
model does not declare (storage paths, password verifiers, tool paths) can never leave the API, and the same models
generate the OpenAPI schema."""
from __future__ import annotations

import json
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Out(BaseModel):
    model_config = ConfigDict(extra="ignore", from_attributes=True)


# ---- requests ------------------------------------------------------------------------------------------------
class LoginIn(In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class PasswordChangeIn(In):
    old_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class UserCreateIn(In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    role: Literal["examiner", "admin"]


class RoleIn(In):
    role: Literal["examiner", "admin"]


class ResetPasswordIn(In):
    new_password: str = Field(min_length=1, max_length=1024)


class CaseCreateIn(In):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)


class MemberIn(In):
    subject_id: str = Field(min_length=1, max_length=128)


class AnalysisIn(In):
    tool: str = Field(default="exiftool", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")


class FindingIn(In):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=20000)
    classification: Literal["observation", "hypothesis"]
    observation_ids: list[str] = Field(default_factory=list, max_length=200)


class ReviewIn(In):
    decision: Literal["confirmed", "rejected"]
    comment: str = Field(default="", max_length=2000)


class EmptyIn(In):
    pass


# ---- responses ---------------------------------------------------------------------------------------------------
class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str


class ErrorOut(BaseModel):
    error: ErrorBody


class UserOut(Out):
    subject_id: str
    username: str
    roles: list[str]
    disabled: Optional[bool] = None
    created_at: Optional[str] = None


class LoginOut(BaseModel):
    token: str = Field(description="Bearer token. Shown once; only its SHA-256 is stored server-side.")
    token_type: Literal["Bearer"] = "Bearer"
    expires_at: str
    user: UserOut


class CaseOut(Out):
    id: str
    name: str
    description: str
    created_by: str
    created_at: str


class MembersOut(BaseModel):
    case_id: str
    members: list[str]


class EvidenceOut(Out):
    id: str
    case_id: str
    original_filename: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    source_description: str
    acquisition: dict[str, Any]
    uploaded_by: str
    uploaded_at: str
    state: Literal["available", "quarantined"]


class IntegrityOut(Out):
    evidence_id: str
    result: Literal["match", "mismatch", "missing", "error"]
    expected_sha256: str
    computed_sha256: Optional[str]
    context: str
    at: str
    state_after: str
    detail: str = ""


class CustodyEventOut(Out):
    evidence_id: str
    seq: int
    at: str
    actor: str
    action: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class ChainReportOut(Out):
    chain: str
    ok: bool
    checked: int
    anchored_entries: int
    broken_at_seq: Optional[int] = None
    reason: Optional[str] = None
    notes: list[str] = []


class RunOut(Out):
    id: str
    case_id: str
    evidence_id: str
    tool: str
    tool_version: str
    adapter_version: str
    status: str
    requested_by: str
    started_at: str
    finished_at: str
    evidence_sha256_before: str
    evidence_sha256_after: str
    command: list[str]
    exit_code: Optional[int]
    detected_type: dict[str, Any]
    limits: dict[str, Any]
    stderr_excerpt: str
    error: str
    raw_output_sha256: Optional[str]
    observation_count: int
    truncated: bool


class ObservationOut(BaseModel):
    id: str
    run_id: str
    evidence_id: str
    kind: str
    key: str
    value: Any = Field(description="Exactly what the tool reported (decoded from the stored JSON text).")
    created_at: str

    @classmethod
    def of(cls, o) -> "ObservationOut":
        try:
            v = json.loads(o.value)
        except ValueError:
            v = o.value
        return cls(id=o.id, run_id=o.run_id, evidence_id=o.evidence_id, kind=o.kind, key=o.key, value=v,
                   created_at=o.created_at)


class ObservationPage(BaseModel):
    items: list[ObservationOut]
    total: int
    limit: int
    offset: int


class JobOut(BaseModel):
    """A durable analysis job. `error.reason` is a short machine code chosen by ARGUS (never tool output)."""
    id: str
    evidence_id: str
    tool: str
    profile: str
    status: Literal["queued", "running", "cancelling", "succeeded", "failed", "cancelled"]
    attempt: int
    max_attempts: int
    created_at: str
    updated_at: str
    finished_at: Optional[str] = None
    run_id: Optional[str] = None
    error: Optional[dict[str, str]] = None


class ReviewOut(Out):
    id: str
    finding_id: str
    reviewer: str
    decision: str
    comment: str
    at: str


class FindingBody(Out):
    id: str
    case_id: str
    title: str
    description: str
    classification: str
    author: str
    created_at: str
    observation_ids: list[str]


class FindingOut(BaseModel):
    finding: FindingBody
    status: Literal["unreviewed", "verified", "rejected", "hypothesis"]
    reviews: list[ReviewOut]


class ReviewResultOut(BaseModel):
    finding_id: str
    status: str


class ReportMetaOut(Out):
    id: str
    case_id: str
    generated_by: str
    generated_at: str
    content_sha256: str


class ReportOut(ReportMetaOut):
    content: dict[str, Any]


class ToolOut(BaseModel):
    tool: str
    integrated: bool
    available: bool
    version: Optional[str] = None
    kinds: Optional[list[str]] = None
    license_note: Optional[str] = None
    note: Optional[str] = None
    reason: Optional[str] = Field(default=None, description="Only shown to admins.")
    state: Optional[Literal["available", "unavailable", "unknown", "planned"]] = Field(
        default=None, description="As REPORTED BY WORKERS. `unknown` = no worker has reported recently; the API never probes tools.")
    profile: Optional[str] = None
    backend: Optional[str] = None
    sandboxed: Optional[bool] = None
    workers_reporting: Optional[int] = None


class HealthOut(BaseModel):
    status: str


REQUEST_MODELS = [LoginIn, PasswordChangeIn, UserCreateIn, RoleIn, ResetPasswordIn, CaseCreateIn, MemberIn, AnalysisIn,
                  FindingIn, ReviewIn, EmptyIn]
