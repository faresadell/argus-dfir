"""Request and response models. Requests: strict types, unknown fields refused. Responses are ALLOWLISTS: a field the
model does not declare (storage paths, password verifiers, tool paths) can never leave the API, and the same models
generate the OpenAPI schema."""
from __future__ import annotations

import json
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Out(BaseModel):
    model_config = ConfigDict(extra="ignore", from_attributes=True)


# ---- requests ------------------------------------------------------------------------------------------------
class LoginIn(In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    otp: Optional[str] = Field(default=None, max_length=32, description="6-digit authenticator code or a recovery code, when the account has "
                                                                          "a second factor")


class MfaEnrollIn(In):
    password: str = Field(min_length=1, max_length=1024)


class MfaCodeIn(In):
    code: str = Field(min_length=6, max_length=32)


class MfaDisableIn(In):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(default="", max_length=32)


class MfaStatusOut(Out):
    status: Literal["none", "pending", "active"]
    since: Optional[str] = None
    configured: bool
    recovery_codes_left: int


class MfaEnrollOut(BaseModel):
    secret: str = Field(description="Base32 TOTP secret. Shown once; stored only encrypted.")
    otpauth_uri: str
    digits: int
    period: int


class MfaActivateOut(BaseModel):
    recovery_codes: list[str] = Field(description="Single-use recovery codes. Shown once; only their SHA-256 is stored.")
    sessions_revoked: bool


class ExternalIdentityIn(In):
    external_subject: str = Field(min_length=1, max_length=255, description="The provider's `sub` claim")
    issuer: Optional[str] = Field(default=None, max_length=512, description="Defaults to the configured provider")


class ExternalIdentityOut(Out):
    id: str
    subject_id: str
    issuer: str
    external_subject: str
    created_by: str
    created_at: str
    revoked_at: Optional[str] = None


class OidcConfigOut(Out):
    enabled: bool
    name: Optional[str] = None
    issuer: Optional[str] = None
    requires_provider_mfa: Optional[bool] = None


class OidcStartOut(BaseModel):
    authorization_url: str


class OidcCallbackIn(In):
    code: str = Field(min_length=1, max_length=2048)
    state: str = Field(min_length=1, max_length=256)


class PasswordChangeIn(In):
    old_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class UserCreateIn(In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    role: Literal["examiner", "admin", "service"]


class RoleIn(In):
    role: Literal["examiner", "admin", "service"]


class ResetPasswordIn(In):
    new_password: str = Field(min_length=1, max_length=1024)


class CaseCreateIn(In):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)


class CaseUpdateIn(In):
    status: Optional[Literal["open", "in_progress", "on_hold", "closed"]] = None
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    note: str = Field(default="", max_length=2000, description="Why the change was made (kept in the case history and the audit chain)")


class MemberIn(In):
    subject_id: str = Field(min_length=1, max_length=128)


class AnalysisIn(In):
    tool: str = Field(default="exiftool", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    partition_artifact_id: Optional[str] = Field(default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$",
                                                 description="Only for tools that analyse one partition of a disk image (sleuthkit_fls_partition): the "
                                                             "`disk_partition` artifact of THIS evidence item to analyse. Refused for other tools.")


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
    mfa: Optional[Literal["none", "pending", "active"]] = None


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


class CaseStateOut(Out):
    """A case with its CURRENT status/name/description: the latest append-only case event applied over the original record."""
    id: str
    name: str
    description: str
    created_by: str
    created_at: str
    status: Literal["open", "in_progress", "on_hold", "closed"]
    updated_at: str
    updated_by: str


class CaseEventOut(Out):
    id: int
    status: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    note: str
    actor: str
    at: str


class CaseDetailOut(CaseStateOut):
    history: list[CaseEventOut]


class AuditEventOut(Out):
    seq: int
    at: str
    actor: str
    action: str
    object_type: str
    object_id: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class DashboardOut(BaseModel):
    """Computed from recorded rows of the caller's own cases only; nothing is estimated."""
    cases: dict[str, Any]
    evidence: dict[str, Any]
    investigations: dict[str, Any]
    findings: dict[str, Any]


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


class EvidenceUploadOut(EvidenceOut):
    triage_status: Optional[Literal["submitted", "unavailable", "refused"]] = None
    triage_request_id: Optional[str] = None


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
    partition_artifact_id: Optional[str] = None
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


class CapabilityOut(BaseModel):
    """One capability of an integrated analyzer, as recorded by the generated Capability Registry. `status` is evidence-derived and capped by a
    declared ceiling; it is NOT a certification. `unverified` = no usable evidence (or stale / runtime mismatch)."""
    capability: str
    adapter: str
    adapter_version: str
    status: Literal["unverified", "tested", "partial", "supported", "failed", "unsupported"]
    recorded_status: str
    declared_ceiling: str
    derived_status: str = Field(description="What the recorded evidence alone allows, before the declared ceiling is applied.")
    evidence_basis: dict[str, int] = Field(description="Number of PASSING mapped tests per evidence type (builder/independent/computed ground truth, golden and "
                                                       "recorded regression, integrity, tool consistency, hostile, parity...). Only ground-truth and parity "
                                                       "entries are evidence of correctness; regression and consistency entries are not.")
    reasons: list[dict[str, Any]]
    stale_components: list[str]
    runtime_mismatch: list[str]
    tests: dict[str, Any]
    failed_tests: list[str]
    not_run_tests: list[str]
    origins_passed: list[str]
    fixture_tool_versions: list[str] = Field(description="Versions the recorded fixtures were produced with (declared in the fixture manifest).")
    observed_tool_versions: list[str] = Field(description="Versions DETECTED in the environment where the tests ran (tool=version).")
    observed_tools_undetected: list[str] = Field(description="Tools whose version could not be detected when the tests ran.")
    limitations: list[str]


class RegistryStateOut(BaseModel):
    state: Literal["available", "unavailable"]
    problems: list[str]
    registry_sha256: str
    evidence_sha256: str


class CapabilitiesOut(BaseModel):
    """`capabilities` is EMPTY whenever the registry is unavailable (missing, unreadable, inconsistent): the API then makes no capability claim."""
    registry: RegistryStateOut
    capabilities: list[CapabilityOut]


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


REQUEST_MODELS = [LoginIn, PasswordChangeIn, UserCreateIn, RoleIn, ResetPasswordIn, CaseCreateIn, CaseUpdateIn, MemberIn, AnalysisIn,
                  FindingIn, ReviewIn, EmptyIn]


# ---- evidence graph (Phase 8) ----------------------------------------------------------------------------------
class GraphRequestIn(In):
    peer_window_seconds: Optional[float] = Field(default=None, ge=0, le=3600, description="connection_peer rule time window (seconds)")


class GraphRequestOut(BaseModel):
    """A queued correlation. The API only records it; a worker computes it. `state`: pending | succeeded | failed."""
    id: str
    case_id: str
    requested_at: str
    params: dict[str, Any]
    state: str
    failed_attempts: int
    run_id: Optional[str] = None


class GraphRunOut(Out):
    id: str
    request_id: str
    case_id: str
    status: str
    started_at: str
    finished_at: str
    params: dict[str, Any]
    input_digest: str
    rule_versions: dict[str, Any]
    counts: dict[str, Any]
    notes: list[Any]
    error: str
    seq: int = 0                                  # recording order of runs (commit order); higher = recorded later
    freshness: Optional[dict[str, Any]] = None   # run status: current | stale | superseded (failed runs: status "failed"), reasons, versions


class ArtifactOut(Out):
    """One normalized statement derived from recorded evidence (never a conclusion). `raw` is verbatim tool output."""
    id: str
    case_id: str
    evidence_id: str
    run_id: Optional[str]
    source_kind: str
    observation_ids: list[str]
    schema_version: int
    type: str
    attrs: dict[str, Any]
    time: Optional[dict[str, Any]]
    raw: list[dict[str, Any]]
    normalizer: str
    normalizer_version: str
    tool: str
    tool_version: str
    record_ref: Optional[str]
    fingerprint: str
    freshness: Optional[dict[str, Any]] = None   # status current|stale|superseded|source_unavailable + reasons (graph/freshness.py)


class ArtifactPage(BaseModel):
    items: list[ArtifactOut]
    total: int
    limit: int
    offset: int


class ArtifactProvenanceOut(BaseModel):
    artifact_id: str
    case_id: str
    schema_version: int
    type: str
    normalizer: dict[str, Any]
    tool: dict[str, Any]
    record_ref: Optional[str]
    source_kind: str
    evidence: dict[str, Any]
    run: Optional[dict[str, Any]]
    observations: list[dict[str, Any]]
    raw: list[dict[str, Any]]
    time: Optional[dict[str, Any]]
    freshness: Optional[dict[str, Any]] = None


class EntityOut(BaseModel):
    id: str
    case_id: str
    type: str
    key: str
    components: dict[str, Any]
    freshness: Optional[dict[str, Any]] = None


class MembershipOut(Out):
    entity_id: str
    artifact_id: str
    rule_id: str
    rule_version: str
    basis: str
    epistemic: str = "inferred"                    # verified (exact identity key) | inferred (rule conditions); from the rule's declared assurance
    freshness: Optional[dict[str, Any]] = None   # status current|stale|superseded|source_unavailable + reasons (graph/freshness.py)


class RelationshipOut(Out):
    """`assurance` has a fixed meaning (exact_identity | bounded_inference | conflict), see docs/spec/GRAPH.md. A relationship
    is a correlation, never a statement of causation."""
    id: str
    case_id: str
    rule_id: str
    rule_version: str
    rel_type: str
    src_entity_id: str
    dst_entity_id: str
    assurance: str
    epistemic: str = "inferred"                    # verified | inferred | conflict, derived from assurance (exact_identity -> verified)
    explanation: dict[str, Any]
    supports: list[str]
    freshness: Optional[dict[str, Any]] = None   # status current|stale|superseded|source_unavailable + reasons (graph/freshness.py)


class EntityDetailOut(BaseModel):
    entity: EntityOut
    memberships: list[MembershipOut]
    relationships: list[RelationshipOut]


class RelationshipDetailOut(BaseModel):
    relationship: RelationshipOut
    supports: list[ArtifactOut]
    independent_sources: int
    source_observation_ids: list[str]
    interpretation: str
    epistemic: str


class TimelineOut(BaseModel):
    rule: dict[str, Any]
    entries: list[dict[str, Any]]
    unanchored: list[dict[str, Any]]
    freshness: Optional[dict[str, Any]] = None   # the latest run's freshness
    history_omitted: int = 0                      # artifacts left out as superseded / source_unavailable (include_history=true shows them)
    sorting: dict[str, Any] = {}                  # the explicit ordering rules (Phase 14)
    limitations: list[str] = []                   # order is not causal order; clock skew; no substitute times
    totals: dict[str, int] = {}                   # all matches per section (the lists are one bounded page each)
    paging: dict[str, Any] = {}                   # limit / offset / next_offset per section


class GraphStatusOut(BaseModel):
    """Is the stored graph of this case current? `state`: not_computed | current | stale. Rows of earlier runs or of other rule versions
    are history: counted here per freshness status, hidden from list endpoints unless include_history=true."""
    case_id: str
    state: str
    latest_run: Optional[GraphRunOut]
    freshness: Optional[dict[str, Any]]
    row_counts: dict[str, Any]


# ---- agent & tool engine (Phase 23) -------------------------------------------------------------------------------------
class EngineRefIn(In):
    node: str = Field(min_length=1, max_length=64)
    path: str = Field(default="", max_length=256, description="JSON pointer into that task's result, e.g. /output/value; empty = whole result")


class EngineTaskIn(In):
    node: str = Field(min_length=1, max_length=64, description="Name of this task inside the request (letters, digits, _ . : -)")
    capability: str = Field(min_length=3, max_length=100, description="A capability declared by at least one registered agent (see GET /v1/engine/agents)")
    inputs: dict[str, Any] = Field(default_factory=dict, description="Validated against the capability's input schema")
    depends_on: list[str] = Field(default_factory=list, max_length=64)
    input_refs: dict[str, EngineRefIn] = Field(default_factory=dict, description="Parameters filled from a dependency's result at run time")
    condition: Optional[dict[str, Any]] = Field(default=None, description="{node, path, equals|exists}: when false the task is cancelled (condition_not_met)")
    tools: list[str] = Field(default_factory=list, max_length=16, description="Tool ids this task is allowed to call. Default: none (deny by default)")
    permissions: list[str] = Field(default_factory=list, max_length=32, description="Permissions delegated to this task; may not exceed the requester's own")
    timeout_s: Optional[float] = Field(default=None, gt=0, le=900)
    max_attempts: Optional[int] = Field(default=None, ge=1, le=3)


class EngineRequestIn(In):
    tasks: list[EngineTaskIn] = Field(min_length=1, max_length=72)
    evidence_ids: list[str] = Field(default_factory=list, max_length=256, description="Evidence of THIS case the tasks may touch (the scope)")
    targets: list[str] = Field(default_factory=list, max_length=64, description="Authorised network/web targets for intrusive tools (exact host/origin or CIDR)")
    authorize_intrusive: bool = False
    authorization_reason: str = Field(default="", max_length=500)


REQUEST_MODELS.append(EngineRequestIn)


class EngineInvestigationIn(In):
    evidence_ids: list[str] = Field(min_length=1, max_length=3, description="Evidence of THIS case to investigate (1..3); the engine plans the analyses from each item's type")
    preserve_recovered_files: bool = Field(default=False, description="Opt in: content recovered from deleted files is preserved as NEW derived evidence items of this case (needs the evidence.ingest permission)")


REQUEST_MODELS.append(EngineInvestigationIn)


class DirectorBudgetIn(In):
    max_tasks: Optional[int] = Field(default=None, ge=1, le=78, description="Most tasks the plan may contain (default 40); a larger plan is refused, never truncated")
    max_task_timeout_s: Optional[float] = Field(default=None, gt=0, le=3600, description="Cap on each task's run time in seconds")
    max_attempts: Optional[int] = Field(default=None, ge=1, le=3, description="Attempts per task")
    max_total_runtime_s: Optional[float] = Field(default=None, gt=0, le=604800, description="Refuse a plan whose worst-case serial run time exceeds this")


class DirectorIn(In):
    team_review: bool = Field(default=False, description="Include executive dispatch and read-only specialist proposals in the budget")
    evidence_ids: list[str] = Field(min_length=1, max_length=3, description="Evidence of THIS case (1..3)")
    goal: Optional[str] = Field(default=None, max_length=40, description="A goal id from GET /v1/engine/director/goals. If absent, `objective` is mapped to one by keyword rules")
    objective: Optional[str] = Field(default=None, max_length=300, description="The goal in a sentence; mapped to a goal by deterministic keyword rules (no model)")
    budget: Optional[DirectorBudgetIn] = None
    preserve_recovered_files: bool = Field(default=False, description="Same opt-in as for an investigation")


REQUEST_MODELS.append(DirectorIn)


class PreviewTaskOut(Out):
    node: str
    capability: str
    depends_on: list[str]
    agents: list[str]
    timeout_s: float
    attempts: int


class DirectorPreviewOut(Out):
    goal: str
    title: str
    rule: str
    seconds: float
    tasks: list[PreviewTaskOut]
    unavailable: list[str]


class DirectorGoalOut(Out):
    id: str
    title: str
    description: str
    capabilities: Optional[list[str]] = None


class DirectorProgressOut(Out):
    request_id: Optional[str] = None
    status: Optional[str] = None
    total: int
    completed: int
    percent: int
    counts: dict[str, int]
    skipped: list[str]
    failed: list[dict[str, Any]]


class AiSettingsIn(In):
    provider: Literal["none", "local", "xai", "openai", "anthropic"]
    model: str = Field(default="", max_length=96)
    api_key: Optional[SecretStr] = Field(default=None, repr=False)


REQUEST_MODELS.append(AiSettingsIn)


class AiSettingsOut(Out):
    provider: str
    model: str
    key_configured: bool
    encryption_available: bool


class AssistantIn(In):
    ai_team: bool = False
    consent_provider: Literal["local", "xai", "openai", "anthropic"] = "local"
    request_id: str = Field(default="", max_length=128)
    view: Literal["hunts", "gaps", "all", "findings", "timeline", "observations", "correlations", "hypotheses"] = "all"
    query: str = Field(default="", max_length=160)
    consent_model: str = Field(default="", max_length=96)


REQUEST_MODELS.append(AssistantIn)


class AssistantHitOut(Out):
    request_id: str
    record_id: str
    group: str
    title: str
    detail: str
    severity: Optional[str]
    agent: Optional[str]


class GoalSuggestionOut(Out):
    group: str
    kind: Literal["ai_hypothesis"]
    narrative: str
    goal: str
    title: str
    request_id: str
    record_id: str


class AIReviewOut(Out):
    role: str
    name: str
    suggestion: Optional[GoalSuggestionOut]


class AssistantOut(Out):
    ai_reviews: list[AIReviewOut]
    matches: int
    runs: int
    older_requests: bool
    hits: list[AssistantHitOut]
    provider: str
    model: str
    local_model: str
    model_status: Literal["off", "suggested", "unavailable"]
    suggestion: Optional[GoalSuggestionOut]


class AdviceOut(Out):
    request_id: str
    label: str
    ai_assisted: bool
    hunts: list[dict[str, Any]]
    playbooks: list[dict[str, Any]]
    collections: list[dict[str, Any]]
    iocs: dict[str, Any]
    notes: list[str]


class VerificationOut(Out):
    verdict: str
    checked: int
    problem_count: int
    warning_count: int
    problems: list[dict[str, Any]]
    warnings: list[dict[str, Any]]
    checks: list[str]
    note: str


class EngineFindingReviewIn(In):
    decision: str = Field(pattern="^(confirmed|false_positive|needs_more_analysis)$", description="confirmed | false_positive | needs_more_analysis")
    comment: str = Field(default="", max_length=1000)


REQUEST_MODELS.append(EngineFindingReviewIn)


class EngineTaskSummaryOut(Out):
    id: str
    node: str
    capability: str
    state: str
    agent_id: Optional[str] = None
    attempt: int
    max_attempts: int
    timeout_s: float
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    depends_on: list[str]
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class EngineRequestOut(Out):
    """`status`: queued | running | completed | failed | cancelled. `result` (once finished) is the consolidated result: findings (evidence-backed),
    hypotheses (never presented as findings), observations, indicators, evidence references, warnings and errors, each tagged with its source task."""
    id: str
    case_id: str
    requested_by: str
    requested_at: str
    status: str
    cancel_requested: bool
    finished_at: Optional[str] = None
    params: Optional[dict[str, Any]] = None
    result: Optional[dict[str, Any]] = None
    tasks: list[EngineTaskSummaryOut] = []


class EngineInvestigationOut(EngineRequestOut):
    """The recorded request plus `plan`: per item the capabilities planned, and `unplanned` (capability + reason) for everything that could not be planned
    (missing agent, unavailable tool). Branches that do not fit an item's type are planned conditionally and SKIPPED by the engine, visible in the tasks."""
    plan: dict[str, Any]


class EngineRequestListItemOut(Out):
    id: str
    case_id: str
    requested_by: str
    requested_at: str
    status: str
    cancel_requested: bool
    finished_at: Optional[str] = None


class EngineEventOut(Out):
    seq: int
    at: str
    actor: str
    event: str
    details: dict[str, Any]
    entry_hash: str
    prev_hash: str


class EngineTaskOut(Out):
    id: str
    request_id: str
    case_id: str
    node: str
    capability: str
    state: str
    attempt: int
    max_attempts: int
    timeout_s: float
    agent_id: Optional[str] = None
    spec: dict[str, Any]
    result: Optional[dict[str, Any]] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    created_at: str
    updated_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    events: list[EngineEventOut]
    event_chain_valid: bool


class EngineAgentOut(Out):
    id: str
    name: str
    version: str
    description: str
    status: str
    ai_assisted: bool
    permissions: list[str]
    max_concurrency: int
    capabilities: list[dict[str, Any]]


class EngineToolOut(Out):
    id: str
    name: str
    version: str
    description: str
    capabilities: list[str]
    permissions: list[str]
    intrusive: bool
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    timeout_s: float
    restrictions: dict[str, Any]
    availability: str
    availability_detail: str
    validation_status: str


class EngineToolStatusOut(Out):
    id: str
    version: str
    status: str
    detail: str


# ---- licensing (L1) ----------------------------------------------------------------------------------------------
class LicenseInstallIn(In):
    document: str = Field(min_length=2, max_length=65536)


class LicenseInfoOut(Out):
    license_id: str
    customer: str
    plan: str
    deployment: str
    seats: Optional[int] = None
    max_cases: Optional[int] = None
    features: list[str]
    issued_at: str
    not_before: str
    not_after: str
    key_id: str


class LicenseUsageOut(Out):
    seats_used: int
    seats_licensed: Optional[int] = None
    cases: int
    max_cases: Optional[int] = None


class ExportStatusOut(Out):
    configured: bool
    fingerprint_sha256: Optional[str] = None


class SupportBundleOut(Out):
    sha256: str
    bundle: dict[str, Any]


class LicenseStatusOut(Out):
    state: str
    writable: bool
    features: list[str]
    reason: str
    checked_at: str
    days_left: Optional[float] = None
    license: Optional[LicenseInfoOut] = None
    installed_at: Optional[str] = None
    installed_by: Optional[str] = None
    document_sha256: Optional[str] = None
    usage: LicenseUsageOut


REQUEST_MODELS.append(LicenseInstallIn)


# ---- incident response (L2) --------------------------------------------------------------------------------------------
_ID128 = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"


class IncidentCreateIn(In):
    title: str = Field(min_length=1, max_length=200)
    category: Literal["ransomware", "account_compromise", "malware", "phishing", "data_exfiltration", "network_intrusion", "insider", "dos",
                      "hunt", "other"]
    severity: Literal["low", "medium", "high", "critical"]
    priority: Literal["p1", "p2", "p3", "p4"]
    summary: str = Field(default="", max_length=4000)
    detected_at: Optional[str] = Field(default=None, max_length=64)


class IncidentUpdateIn(In):
    status: Optional[Literal["new", "triage", "investigating", "containing", "eradicating", "recovering", "post_incident", "closed"]] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    priority: Optional[Literal["p1", "p2", "p3", "p4"]] = None
    assignee: Optional[str] = Field(default=None, pattern=_ID128)
    note: str = Field(default="", max_length=4000)


class PlaybookApplyIn(In):
    playbook_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")


class IncidentTaskIn(In):
    title: str = Field(min_length=1, max_length=200)
    phase: Literal["triage", "investigate", "contain", "eradicate", "recover", "post_incident"]
    kind: Literal["collect", "investigate", "hunt", "contain", "eradicate", "recover", "review"]
    guidance: str = Field(default="", max_length=4000)


class LessonIn(In):
    kind: Literal["lesson", "followup"]
    text: str = Field(min_length=1, max_length=4000)


class TaskEventIn(In):
    kind: Literal["status", "note", "link", "approval_requested", "executed", "verified"]
    status: Optional[Literal["open", "in_progress", "done", "skipped", "blocked"]] = None
    note: str = Field(default="", max_length=4000)
    link_kind: Optional[Literal["evidence", "engine_request", "finding", "hunt"]] = None
    link_id: Optional[str] = Field(default=None, pattern=_ID128)


class TaskDecisionIn(In):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=4000)


class PlaybookStepOut(Out):
    id: str
    phase: str
    kind: str
    title: str
    guidance: str
    success: str
    action: Optional[str] = None
    requires_approval: bool


class PlaybookOut(Out):
    id: str
    version: str
    title: str
    categories: list[str]
    summary: str
    prerequisites: list[str]
    evidence_sources: list[str]
    success_criteria: list[str]
    failure_handling: list[str]
    report_sections: list[str]
    sha256: str
    steps: list[PlaybookStepOut]


class TaskNoteOut(Out):
    text: str
    at: str
    by: str
    event: str


class TaskLinkOut(Out):
    kind: str
    id: str


class IncidentTaskOut(Out):
    id: str
    incident_id: str
    playbook_id: Optional[str] = None
    step_id: Optional[str] = None
    title: str
    phase: str
    kind: str
    action: Optional[str] = None
    requires_approval: bool
    guidance: str
    success: str
    created_at: str
    status: str
    approval: str
    approval_requested_by: Optional[str] = None
    approved_by: Optional[str] = None
    executed_by: Optional[str] = None
    verified_by: Optional[str] = None
    links: list[TaskLinkOut]
    notes: list[TaskNoteOut]
    updated_at: str


class AppliedPlaybookOut(Out):
    id: str
    version: str
    sha256: str
    at: str
    by: str


class LessonOut(Out):
    kind: str
    text: str
    at: str
    by: str


class IncidentOut(Out):
    id: str
    case_id: str
    title: str
    category: str
    summary: str
    status: str
    severity: str
    priority: str
    assignee: Optional[str] = None
    detected_at: Optional[str] = None
    created_by: str
    created_at: str
    updated_at: str
    updated_by: str
    playbooks: list[AppliedPlaybookOut]
    lessons: list[LessonOut]
    open_approvals: int = 0
    task_counts: Optional[dict[str, int]] = None
    tasks: Optional[list[IncidentTaskOut]] = None


class IncidentTimelineItemOut(Out):
    at: str
    actor: str
    kind: str
    text: str
    ref: str


REQUEST_MODELS.extend([IncidentCreateIn, IncidentUpdateIn, PlaybookApplyIn, IncidentTaskIn, LessonIn, TaskEventIn, TaskDecisionIn])


# ---- legal hold, retention, disposal (service_retention.py; docs/RETENTION.md) --------------------------------------------------------
class LegalHoldIn(In):
    action: Literal["place", "release"]
    reason: str = Field(min_length=1, max_length=2000)
    matter_ref: str = Field(default="", max_length=200)


class DisposalRequestIn(In):
    reason: str = Field(min_length=1, max_length=2000)


class DisposalDecisionIn(In):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=2000)


class LegalHoldEventOut(Out):
    id: int
    action: str
    reason: str
    matter_ref: str
    actor: str
    at: str


class LegalHoldOut(Out):
    case_id: str
    on_hold: bool
    events: list[LegalHoldEventOut]


class RetentionCaseOut(Out):
    """Metadata only: no case name, description or evidence content."""
    case_id: str
    status: str
    created_at: str
    closed_at: Optional[str] = None
    eligible_at: Optional[str] = None
    evidence_items: int
    evidence_bytes: int
    legal_hold: bool
    disposed: bool
    open_incidents: int
    eligible: bool
    blocking_reasons: list[str]


class RetentionOverviewOut(Out):
    retention_days: Optional[int] = None
    disposal_enabled: bool
    cases: list[RetentionCaseOut]


class DisposalEventOut(Out):
    id: int
    kind: str
    note: str
    detail: dict
    actor: str
    at: str


class DisposalOut(Out):
    id: str
    case_id: str
    reason: str
    basis: dict
    requested_by: str
    requested_at: str
    state: Literal["pending", "approved", "rejected", "executed"]
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    rejected_by: Optional[str] = None
    rejection_reason: Optional[str] = None
    executed_by: Optional[str] = None
    executed_at: Optional[str] = None
    bytes_remaining: list[str]
    events: list[DisposalEventOut]
    certificate: Optional[dict] = None


REQUEST_MODELS.extend([LegalHoldIn, DisposalRequestIn, DisposalDecisionIn])


# ---- threat hunting (service_hunt.py; docs/THREAT_HUNTING.md) ---------------------------------------------------------------------------
_ATTACK_ID = r"^T\d{4}(\.\d{3})?$"


class IocSetIn(In):
    name: str = Field(min_length=1, max_length=200)
    format: Literal["csv", "stix", "misp"]
    content: str = Field(min_length=1, max_length=5 * 1024 * 1024)


class HuntCreateIn(In):
    kind: Literal["library", "query", "ioc"]
    title: str = Field(default="", max_length=200)
    hypothesis: str = Field(default="", max_length=4000)
    library_id: Optional[str] = Field(default=None, pattern=r"^[a-z0-9_]{3,64}$")
    query: Optional[dict[str, Any]] = None
    ioc_set_id: Optional[str] = Field(default=None, pattern=_ID128)
    attack: Optional[list[str]] = Field(default=None, max_length=50)


class HuntNoteIn(In):
    text: str = Field(min_length=1, max_length=4000)


class HuntConcludeIn(In):
    conclusion: Literal["confirmed", "refuted", "inconclusive"]
    note: str = Field(min_length=1, max_length=4000)


class HuntReopenIn(In):
    note: str = Field(min_length=1, max_length=4000)


class HuntEscalateIn(In):
    severity: Literal["low", "medium", "high", "critical"]
    priority: Literal["p1", "p2", "p3", "p4"]
    summary: str = Field(default="", max_length=4000)


class LibraryHuntOut(Out):
    id: str
    version: str
    title: str
    hypothesis: str
    attack: list[str]
    requires: list[dict]
    query: dict
    false_positives: str
    next_steps: str = ""
    references: list[Any] = []
    sha256: str


class IocOut(Out):
    type: str
    value: str
    note: str = ""


class IocSetOut(Out):
    id: str
    case_id: str
    name: str
    format: str
    source_sha256: str
    created_by: str
    created_at: str
    ioc_count: Optional[int] = None
    unsupported_count: Optional[int] = None
    iocs: Optional[list[IocOut]] = None
    unsupported: Optional[list[dict]] = None


class HuntRunOut(Out):
    id: str
    hunt_id: str
    case_id: str
    status: Literal["matches", "no_matches", "no_data"]
    match_count: int
    examined: int
    result: dict
    actor: str
    at: str


class HuntNoteOut(Out):
    text: str
    actor: str
    at: str


class HuntOut(Out):
    id: str
    case_id: str
    title: str
    kind: str
    hypothesis: str
    definition: dict
    attack: list[str]
    created_by: str
    created_at: str
    state: Literal["open", "concluded"]
    conclusion: Optional[str] = None
    conclusion_note: Optional[str] = None
    concluded_by: Optional[str] = None
    concluded_at: Optional[str] = None
    incident_id: Optional[str] = None
    notes: list[HuntNoteOut]
    run_count: int
    last_run: Optional[HuntRunOut] = None


class AttackCoverageOut(Out):
    techniques: dict[str, dict]
    hunts_run: int
    note: str


REQUEST_MODELS.extend([IocSetIn, HuntCreateIn, HuntNoteIn, HuntConcludeIn, HuntReopenIn, HuntEscalateIn])


# ---- endpoints and governed collection (service_fleet.py; docs/ENDPOINTS.md) ------------------------------------------------------------
class EnrollmentTokenIn(In):
    label: str = Field(min_length=1, max_length=200)
    ttl_hours: int = Field(default=24, ge=1, le=168)


class EndpointRevokeIn(In):
    reason: str = Field(min_length=1, max_length=2000)


class CollectionRequestIn(In):
    endpoint_id: str = Field(pattern=_ID128)
    profile_id: str = Field(pattern=r"^[a-z0-9_]{3,64}$")
    reason: str = Field(min_length=1, max_length=2000)


class CollectionDecisionIn(In):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=2000)


class CollectionCancelIn(In):
    note: str = Field(min_length=1, max_length=2000)


class AgentEnrollIn(In):
    token: str = Field(min_length=40, max_length=80)
    hostname: str = Field(min_length=1, max_length=255)
    os: Literal["linux", "windows", "macos"]
    arch: str = Field(min_length=1, max_length=32)
    agent_version: str = Field(min_length=1, max_length=64)


class AgentHeartbeatIn(In):
    agent_version: str = Field(min_length=1, max_length=64)
    info: dict[str, Any] = Field(default_factory=dict)


class AgentManifestEntryIn(In):
    path: Optional[str] = Field(default=None, max_length=1024)
    glob: Optional[str] = Field(default=None, max_length=512)
    sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    reason: Optional[str] = Field(default=None, max_length=600)


class AgentCompleteIn(In):
    collected: list[AgentManifestEntryIn] = Field(default_factory=list, max_length=10000)
    skipped: list[AgentManifestEntryIn] = Field(default_factory=list, max_length=10000)
    errors: list[AgentManifestEntryIn] = Field(default_factory=list, max_length=10000)


class CollectionItemOut(Out):
    glob: str
    description: str = ""


class CollectionProfileOut(Out):
    id: str
    version: str
    title: str
    platform: str
    description: str
    requires_approval: bool
    privacy_note: str = ""
    limitations: str = ""
    max_files: int
    max_file_bytes: int
    max_total_bytes: int
    items: list[CollectionItemOut]
    sha256: str


class EnrollmentTokenOut(Out):
    id: str
    label: str
    created_by: str
    created_at: str
    expires_at: str
    state: Optional[str] = None
    revoked_at: Optional[str] = None
    used_by_endpoint: Optional[str] = None
    token: Optional[str] = None               # only in the creation response, shown once
    job_public_key: Optional[str] = None


class EndpointOut(Out):
    id: str
    enrollment_token_id: str
    hostname: str
    os: str
    arch: str
    agent_version: str
    enrolled_at: str
    last_seen: Optional[str] = None
    reported_agent_version: Optional[str] = None
    info: dict = {}
    status: Literal["online", "offline", "revoked"]
    revoked_at: Optional[str] = None
    revocation_reason: Optional[str] = None
    revoked_by: Optional[str] = None


class CollectionArtifactOut(Out):
    path: str
    evidence_id: str
    sha256: str
    size_bytes: int
    at: str


class CollectionEventOut(Out):
    id: int
    kind: str
    detail: dict
    actor: str
    at: str


class CollectionOut(Out):
    id: str
    case_id: str
    endpoint_id: str
    endpoint_hostname: Optional[str] = None
    profile_id: str
    profile_version: str
    profile_sha256: str
    reason: str
    requires_approval: bool
    requested_by: str
    requested_at: str
    expires_at: str
    signature: str
    state: Literal["pending_approval", "ready", "delivered", "completed", "failed", "rejected", "cancelled", "expired"]
    approved_by: Optional[str] = None
    decided_at: Optional[str] = None
    decision_note: Optional[str] = None
    delivered_at: Optional[str] = None
    finished_at: Optional[str] = None
    cancelled_by: Optional[str] = None
    failure: Optional[str] = None
    artifacts: list[CollectionArtifactOut]
    manifest: Optional[dict] = None
    events: Optional[list[CollectionEventOut]] = None


class AgentEnrollOut(Out):
    endpoint_id: str
    credential: str
    job_public_key: str


class AgentHeartbeatOut(Out):
    endpoint_id: str
    server_time: str


class AgentUploadedOut(Out):
    path: str
    sha256: str


class AgentJobOut(Out):
    job: dict
    signature: str
    uploaded: list[AgentUploadedOut]


class AgentUploadOut(Out):
    evidence_id: str
    sha256: str
    size_bytes: int


class AgentCompleteOut(Out):
    id: str
    state: str
    failure: Optional[str] = None
    artifacts: list[CollectionArtifactOut]


REQUEST_MODELS.extend([EnrollmentTokenIn, EndpointRevokeIn, CollectionRequestIn, CollectionDecisionIn, CollectionCancelIn, AgentEnrollIn,
                       AgentHeartbeatIn, AgentCompleteIn])
