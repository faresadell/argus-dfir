// Types mirroring the Ravnir API response models (services/api/argus_api/schemas.py). Fields the API does not declare never arrive.

export type Role = "admin" | "examiner" | "service";

export interface User {
  subject_id: string;
  username: string;
  roles: Role[];
  disabled?: boolean | null;
  created_at?: string | null;
  mfa?: "none" | "pending" | "active" | null;
}

export interface MfaStatus {
  status: "none" | "pending" | "active";
  since?: string | null;
  configured: boolean;
  recovery_codes_left: number;
}

export interface ExternalIdentity {
  id: string;
  subject_id: string;
  issuer: string;
  external_subject: string;
  created_by: string;
  created_at: string;
  revoked_at?: string | null;
}

export type CaseStatus = "open" | "in_progress" | "on_hold" | "closed";

export interface CaseState {
  id: string;
  name: string;
  description: string;
  created_by: string;
  created_at: string;
  status: CaseStatus;
  updated_at: string;
  updated_by: string;
}

export interface CaseEvent {
  id: number;
  status?: CaseStatus | null;
  name?: string | null;
  description?: string | null;
  note: string;
  actor: string;
  at: string;
}

export interface CaseDetail extends CaseState {
  history: CaseEvent[];
}

export interface Members {
  case_id: string;
  members: string[];
}

export interface Evidence {
  id: string;
  case_id: string;
  original_filename: string;
  size_bytes: number;
  sha256: string;
  sha1: string;
  md5: string;
  source_description: string;
  acquisition: Record<string, unknown>;
  uploaded_by: string;
  uploaded_at: string;
  state: "available" | "quarantined";
}

export interface IntegrityResult {
  evidence_id: string;
  result: "match" | "mismatch" | "missing" | "error";
  expected_sha256: string;
  computed_sha256: string | null;
  context: string;
  at: string;
  state_after: string;
  detail: string;
}

export interface CustodyEvent {
  evidence_id: string;
  seq: number;
  at: string;
  actor: string;
  action: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface ChainReport {
  chain: string;
  ok: boolean;
  checked: number;
  anchored_entries: number;
  broken_at_seq?: number | null;
  reason?: string | null;
  notes: string[];
}

export interface AuditEvent {
  seq: number;
  at: string;
  actor: string;
  action: string;
  object_type: string;
  object_id: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface Dashboard {
  cases: { total: number; by_status: Record<string, number> };
  evidence: { total: number; bytes: number; quarantined: number };
  investigations: {
    total: number;
    by_status: Record<string, number>;
    recent: { id: string; case_id: string; case_name: string; status: string; requested_at: string; finished_at: string | null; findings: number }[];
  };
  findings: { by_severity: Record<string, number>; total: number; unreviewed: number; basis: string };
}

// ---- engine ---------------------------------------------------------------------------------------------------------------------------
export type TaskState = "queued" | "validated" | "assigned" | "running" | "completed" | "failed" | "cancelled" | "timed_out";
export type RequestStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface TaskSummary {
  id: string;
  node: string;
  capability: string;
  state: TaskState;
  agent_id?: string | null;
  attempt: number;
  max_attempts: number;
  timeout_s: number;
  error_code?: string | null;
  error_message?: string | null;
  depends_on: string[];
  started_at?: string | null;
  finished_at?: string | null;
}

export interface Basis {
  evidence_id: string;
  sha256?: string;
  locator?: string;
}

export interface ResultSource {
  agent?: string | null;
  node?: string;
  task_id?: string;
}

export interface ResultItem {
  item_id: string;
  kind: "finding" | "observation" | "hypothesis" | "indicator" | string;
  title: string;
  detail?: string;
  severity?: Severity;
  confidence?: number;
  basis: Basis[];
  data: Record<string, unknown>;
  source: ResultSource;
}

export interface TimelineEvent {
  event_id: string;
  kind: string;
  description: string;
  normalized_utc?: string | null;
  source_timestamp?: string;
  source_field?: string;
  timezone_basis?: string;
  offset_minutes?: number | null;
  precision?: string;
  uncertain?: boolean;
  placed?: boolean;
  notes?: string[];
  basis: Basis[];
  data: Record<string, unknown>;
  source: ResultSource;
}

export interface Correlation {
  correlation_id: string;
  rule: string;
  title: string;
  explanation: string;
  not_established: string;
  severity: Severity;
  confidence: number;
  evidence_ids: string[];
  members: string[];
  window_utc?: string[];
  link?: "verified" | "inferred";                 // verified only for exact-identity rules (same hash); added in L6
}

export interface EngineResult {
  status: string;
  findings: ResultItem[];
  hypotheses: ResultItem[];
  observations: ResultItem[];
  indicators: ResultItem[];
  correlations: Correlation[];
  timeline: TimelineEvent[];
  timeline_unplaced: TimelineEvent[];
  evidence_refs: { evidence_id: string; sha256: string }[];
  warnings: { node: string; warning: string }[];
  errors: { node?: string; code?: string; message?: string; error?: string }[];
  skipped: { node: string; reason: string; message: string }[];
  counts: Record<string, number>;
  tasks: Record<string, { agent: string | null; attempts: number; error_code: string | null; state: TaskState; task_id: string }>;
}

export interface EngineRequest {
  id: string;
  case_id: string;
  requested_by: string;
  requested_at: string;
  status: RequestStatus;
  cancel_requested: boolean;
  finished_at?: string | null;
  params?: Record<string, unknown> | null;
  result?: EngineResult | null;
  tasks: TaskSummary[];
}

export interface InvestigationPlan {
  director?: { goal_title: string; selection: { rule: string }; budget: { worst_case_serial_seconds: number } };
  evidence: { evidence_id: string; node_prefix: string; planned_capabilities: string[] }[];
  unplanned: { capability: string; reason: string }[];
  task_count: number;
  note?: string;
}

export interface EngineInvestigation extends EngineRequest {
  plan: InvestigationPlan;
}

export interface EngineRequestListItem {
  id: string;
  case_id: string;
  requested_by: string;
  requested_at: string;
  status: RequestStatus;
  cancel_requested: boolean;
  finished_at?: string | null;
}

export interface EngineTaskEvent {
  seq: number;
  at: string;
  actor: string;
  event: string;
  details: Record<string, unknown>;
  entry_hash: string;
  prev_hash: string;
}

export interface EngineTask {
  id: string;
  request_id: string;
  case_id: string;
  node: string;
  capability: string;
  state: TaskState;
  attempt: number;
  max_attempts: number;
  timeout_s: number;
  agent_id?: string | null;
  spec: Record<string, unknown>;
  result?: Record<string, unknown> | null;
  error_code?: string | null;
  error_message?: string | null;
  created_at: string;
  updated_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  events: EngineTaskEvent[];
  event_chain_valid: boolean;
}

export interface EngineAgent {
  id: string;
  name: string;
  version: string;
  description: string;
  status: string;
  ai_assisted: boolean;
  permissions: string[];
  max_concurrency: number;
  capabilities: { name?: string; description?: string; [k: string]: unknown }[];
}

export interface EngineTool {
  id: string;
  name: string;
  version: string;
  description: string;
  capabilities: string[];
  permissions: string[];
  intrusive: boolean;
  timeout_s: number;
  restrictions: Record<string, unknown>;
  availability: string;
  availability_detail: string;
  validation_status: string;
}

export interface AnalyzerTool {
  tool: string;
  integrated: boolean;
  available: boolean;
  version?: string;
  kinds?: string[];
  license_note?: string;
  note?: string;
  reason?: string;
  state?: "available" | "unavailable" | "unknown" | "planned";
  profile?: string;
  backend?: string;
  sandboxed?: boolean;
  workers_reporting?: number;
}

export interface Capability {
  capability: string;
  adapter: string;
  adapter_version: string;
  status: string;
  declared_ceiling: string;
  limitations: string[];
  observed_tool_versions: string[];
}

export interface CapabilitiesOut {
  registry: { state: "available" | "unavailable"; problems: string[]; registry_sha256: string; evidence_sha256: string };
  capabilities: Capability[];
}

export interface FindingReview {
  at: string;
  reviewer: string;
  decision: "confirmed" | "false_positive" | "needs_more_analysis";
  comment: string;
  audit_seq: number;
}

export type FindingReviews = Record<string, FindingReview[]>;

export interface InvestigationReport {
  report_version: number;
  generated_at: string;
  request_id: string;
  request_status: string;
  case: { id: string; name: string; description: string; created_at: string };
  executive_summary: string;
  methodology: string;
  evidence: { evidence_id: string; filename: string; size_bytes: number; sha256: string; classification?: string; state: string }[];
  tools_used: { tool: string; version: string }[];
  tool_availability: { tool: string; version: string; status: string; detail: string }[];
  coverage: { tasks_by_state: Record<string, number>; not_completed: { node: string; state: string; error_code: string | null }[] };
  findings: { item_id: string; title: string; severity: Severity; review_status: string; rule?: string; explanation?: FindingExplanation }[];
  manager_review?: ManagerReview;
  limitations: string[];
  unavailable_capabilities: { tool: string; status: string; detail: string }[];
  timeline?: { when_utc: string; kind: string; description: string; uncertain?: boolean }[];
  timeline_unplaced?: { kind: string; description: string; note: string }[];
  conclusion: string;
  sha256: string;
}

export interface FindingExplanation {
  method: "deterministic_rule" | "deterministic_check";
  rule: string;
  catalogued: boolean;
  rule_entry: { nature?: string; logic?: string; thresholds?: string; benign?: string; limits?: string; link?: string; note?: string };
  nature_meaning: string;
  link?: "verified" | "inferred" | null;
  produced_by: { agent: string; task_node: string; task_id: string };
  tools: { tool: string; version: string }[];
  evidence: { evidence_id: string; sha256: string; locator?: string | null }[];
  severity_basis: string;
}

export interface ManagerReview {
  note: string;
  coverage: { evidence_id: string; classification: string; status: "analysed" | "partially_analysed" | "not_analysed"; reason: string; rule_findings: number }[];
  gaps: string[];
  recommendations: { id: string; kind: "collect" | "rerun" | "manual_review"; text: string; because_findings: string[]; because_evidence: string[] }[];
  pivots: { kind: string; value: string; evidence_ids: string[]; finding_ids: string[]; meaning: string }[];
}

export interface ApiErrorBody {
  error: { code: string; message: string; request_id?: string };
}

// ---- incident response (L2) ----
export interface PlaybookStep { id: string; phase: string; kind: string; title: string; guidance: string; success: string; action?: string | null; requires_approval: boolean }
export interface Playbook {
  id: string; version: string; title: string; categories: string[]; summary: string; prerequisites: string[]; evidence_sources: string[];
  success_criteria: string[]; failure_handling: string[]; report_sections: string[]; sha256: string; steps: PlaybookStep[];
}
export interface IncidentTask {
  id: string; incident_id: string; playbook_id?: string | null; step_id?: string | null; title: string; phase: string; kind: string;
  action?: string | null; requires_approval: boolean; guidance: string; success: string; created_at: string; status: string; approval: string;
  approval_requested_by?: string | null; approved_by?: string | null; executed_by?: string | null; verified_by?: string | null;
  links: { kind: string; id: string }[]; notes: { text: string; at: string; by: string; event: string }[]; updated_at: string;
}
export interface Incident {
  id: string; case_id: string; title: string; category: string; summary: string; status: string; severity: string; priority: string;
  assignee?: string | null; detected_at?: string | null; created_by: string; created_at: string; updated_at: string; updated_by: string;
  playbooks: { id: string; version: string; sha256: string; at: string; by: string }[];
  lessons: { kind: string; text: string; at: string; by: string }[];
  open_approvals: number; task_counts?: Record<string, number> | null; tasks?: IncidentTask[] | null;
}
export interface IncidentTimelineItem { at: string; actor: string; kind: string; text: string; ref: string }

// ---- threat hunting (docs/THREAT_HUNTING.md) -------------------------------------------------------------------------------------
export interface HuntCondition { field: string; op: string; value?: unknown; case?: "insensitive" }
export interface HuntQuery { source: string; type: string; all?: HuntCondition[]; any?: HuntCondition[] }
export interface LibraryHunt {
  id: string; version: string; title: string; hypothesis: string; attack: string[]; requires: { source: string; type: string }[];
  query: HuntQuery; false_positives: string; next_steps: string; sha256: string;
}
export interface IocSet {
  id: string; case_id: string; name: string; format: string; source_sha256: string; created_by: string; created_at: string;
  ioc_count?: number; unsupported_count?: number; iocs?: { type: string; value: string; note: string }[]; unsupported?: { entry: string; reason: string }[];
}
export interface HuntMatch {
  source: string; type: string; ref: Record<string, string>; evidence_ids: string[]; time_utc?: string | null; summary: string;
  assurance: "exact" | "text"; matched: { field: string; op?: string; ioc_type?: string; ioc?: string; observed: unknown }[];
}
export interface HuntCoverageItem { source: string; type: string; records: number }
export interface HuntRunResult {
  status: string; match_count: number; matches?: HuntMatch[]; truncated?: boolean; examined: number; iocs_matched?: number | null;
  coverage: { present: HuntCoverageItem[]; missing: HuntCoverageItem[] }; inventory: Record<string, Record<string, number>>; notes: string;
  engine_requests?: { request_id: string; status: string; requested_at: string }[]; artifacts_examined?: number;
}
export interface HuntRun {
  id: string; hunt_id: string; case_id: string; status: "matches" | "no_matches" | "no_data"; match_count: number; examined: number;
  result: HuntRunResult; actor: string; at: string;
}
export interface Hunt {
  id: string; case_id: string; title: string; kind: "library" | "query" | "ioc"; hypothesis: string; definition: Record<string, unknown>;
  attack: string[]; created_by: string; created_at: string; state: "open" | "concluded"; conclusion?: string | null; conclusion_note?: string | null;
  concluded_by?: string | null; concluded_at?: string | null; incident_id?: string | null; notes: { text: string; actor: string; at: string }[];
  run_count: number; last_run?: HuntRun | null;
}
export interface AttackCoverage {
  techniques: Record<string, { hunts: { hunt_id: string; title: string; status: string }[]; findings: number }>; hunts_run: number; note: string;
}

// ---- endpoints and governed collection (docs/ENDPOINTS.md) -------------------------------------------------------------------------
export interface CollectionProfile {
  id: string; version: string; title: string; platform: "linux" | "windows" | "macos"; description: string; requires_approval: boolean;
  privacy_note: string; limitations: string; max_files: number; max_file_bytes: number; max_total_bytes: number;
  items: { glob: string; description: string }[]; snapshots?: string[]; sha256: string;
}
export interface EnrollmentToken {
  id: string; label: string; created_by: string; created_at: string; expires_at: string; state?: "active" | "used" | "revoked" | "expired";
  revoked_at?: string | null; used_by_endpoint?: string | null; token?: string | null; job_public_key?: string | null;
}
export interface Endpoint {
  id: string; enrollment_token_id: string; hostname: string; os: string; arch: string; agent_version: string; enrolled_at: string;
  last_seen?: string | null; reported_agent_version?: string | null; info: Record<string, unknown>; status: "online" | "offline" | "revoked";
  revoked_at?: string | null; revocation_reason?: string | null; revoked_by?: string | null;
}
export type CollectionState = "pending_approval" | "ready" | "delivered" | "completed" | "failed" | "rejected" | "cancelled" | "expired";
export interface Collection {
  id: string; case_id: string; endpoint_id: string; endpoint_hostname?: string | null; profile_id: string; profile_version: string; profile_sha256: string;
  reason: string; requires_approval: boolean; requested_by: string; requested_at: string; expires_at: string; signature: string; state: CollectionState;
  approved_by?: string | null; decided_at?: string | null; decision_note?: string | null; delivered_at?: string | null; finished_at?: string | null;
  cancelled_by?: string | null; failure?: string | null;
  artifacts: { path: string; evidence_id: string; sha256: string; size_bytes: number; at: string }[];
  manifest?: { collected?: { path: string; sha256: string }[]; skipped?: { path?: string; glob?: string; reason: string }[];
    errors?: { path?: string; reason: string }[] } | null;
  events?: { id: number; kind: string; detail: Record<string, unknown>; actor: string; at: string }[] | null;
}
