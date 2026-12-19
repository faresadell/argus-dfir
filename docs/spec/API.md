# HTTP API (Phase 5)

## Status
A versioned HTTP API (`/v1`) over the existing `EvidenceService`: **no business logic is duplicated** and **no authorization
decision is made in the transport layer**. Every handler maps one request onto one service call, and the service decides
(session validity, role, case membership, integrity gates, audit). Implemented with Starlette (ASGI) + uvicorn + pydantic
(`services/api/argus_api`). It is **not declared production-ready** (see "Remaining limitations").

Run (loopback, development): `ARGUS_DATA_DIR=./data ARGUS_AUTH=session PYTHONPATH=packages/core:services/api python -m argus_api`.
There is no frontend in this repository and no sample data: every response comes from the repository.
The machine-readable contract is served at `GET /v1/openapi.json` (disable with `ARGUS_API_OPENAPI=0`).

## Authentication on the wire
`POST /v1/auth/login` {"username","password"[,"otp"]} returns `{"token","expires_at","user"}` once. Send it as
`Authorization: Bearer <token>`. The token is an opaque server-side session (docs/spec/AUTHENTICATION.md): identity and
roles are always loaded from the server's records; any user/role header or body field is ignored or rejected
(`422` for unknown body fields). `POST /v1/auth/logout` revokes it. **No cookies are ever set**, so CSRF does not apply; a
cookie-only request is simply unauthenticated. A future browser frontend must keep the token in memory (not in a cookie)
and send the header itself.

The `/v1/agent/*` routes are for enrolled endpoint agents only (docs/ENDPOINTS.md). They take an endpoint credential
(`Authorization: Bearer aep_...`, issued once by `POST /v1/agent/enroll`), never a user session, and a user token is refused there. They are
rate limited per endpoint (`ARGUS_RATE_AGENT_PER_MIN`, default 600).

## Endpoints (generated from the endpoint table; a test fails if this table drifts)
| Method | Path | Auth | Summary | Notes |
|---|---|---|---|---|
| GET | `/healthz` | none | Liveness (no data, no auth) | - |
| GET | `/readyz` | none | Readiness: database reachable and schema present | - |
| GET | `/v1/openapi.json` | none | This OpenAPI document | - |
| GET | `/v1/tools` | Bearer | Tool catalog and REAL integration status | - |
| GET | `/v1/capabilities` | Bearer | Capability Registry: evidence-derived status of each integrated analyzer capability | - |
| POST | `/v1/auth/login` | none | Log in; returns a bearer token (shown once) | rate:login |
| POST | `/v1/auth/logout` | Bearer | Revoke the current session | - |
| GET | `/v1/auth/session` | Bearer | Who am I (resolved server-side from the token) | - |
| POST | `/v1/auth/password` | Bearer | Change own password; revokes all own sessions | rate:sensitive |
| GET | `/v1/auth/mfa` | Bearer | Own second-factor status | - |
| POST | `/v1/auth/mfa/enroll` | Bearer | Start TOTP enrolment (needs the password); returns the secret once | rate:sensitive |
| POST | `/v1/auth/mfa/activate` | Bearer | Confirm enrolment with a code; returns recovery codes once and ends all sessions | rate:sensitive |
| POST | `/v1/auth/mfa/disable` | Bearer | Remove own second factor (password and a code); ends all sessions | rate:sensitive |
| GET | `/v1/auth/oidc/config` | none | Whether single sign-on is configured, and the provider's display name | - |
| POST | `/v1/auth/oidc/start` | none | Start an OpenID Connect sign-in; returns the provider URL to open | rate:login |
| POST | `/v1/auth/oidc/callback` | none | Finish an OpenID Connect sign-in with the provider's code and state | rate:login |
| GET | `/v1/admin/ai` | Bearer | Admin reads provider and configured status. No key returned | - |
| POST | `/v1/admin/ai` | Bearer | Admin replaces or disables provider settings. A hosted key is write-only | - |
| GET | `/v1/license` | Bearer | Licence state, plan, entitlements and usage (verified offline; never phones home) | - |
| POST | `/v1/license` | Bearer | Install a vendor-signed licence (admin); the signature is verified before it is recorded | - |
| GET | `/v1/export/status` | Bearer | Whether signed case export is configured, and the signing key's fingerprint | - |
| POST | `/v1/cases/{case_id}/export` | Bearer | Signed export bundle of a case's records (members; ZIP, no evidence bytes; audited) | - |
| POST | `/v1/support-bundle` | Bearer | Diagnostics for the vendor without evidence, case content or secrets (admin; audited) | - |
| GET | `/v1/playbooks` | Bearer | Incident playbooks with steps, approval requirements and file SHA-256 (examiners) | - |
| GET | `/v1/incidents` | Bearer | Incidents in the caller's cases | - |
| POST | `/v1/cases/{case_id}/incidents` | Bearer | Open an incident in a case (member; `incident.write`) | - |
| GET | `/v1/cases/{case_id}/incidents` | Bearer | Incidents of one case (member) | - |
| GET | `/v1/incidents/{incident_id}` | Bearer | Incident state derived from its append-only events, with tasks | - |
| POST | `/v1/incidents/{incident_id}/update` | Bearer | Status, severity, priority, assignee, summary; closing needs finished tasks and a lesson | - |
| POST | `/v1/incidents/{incident_id}/playbooks` | Bearer | Apply a playbook: creates its tasks atomically (once per playbook) | - |
| POST | `/v1/incidents/{incident_id}/tasks` | Bearer | Add a manual task (never carries a system action) | - |
| POST | `/v1/incidents/{incident_id}/lessons` | Bearer | Record a lesson, follow-up or review note | - |
| GET | `/v1/incidents/{incident_id}/timeline` | Bearer | Ordered incident and task events | - |
| GET | `/v1/incidents/{incident_id}/report` | Bearer | Incident report from recorded data (`format=json` or `html`; `X-Report-SHA256`) | - |
| POST | `/v1/incident-tasks/{task_id}/events` | Bearer | Task status, note, link (same case only), approval request, execution, verification | - |
| POST | `/v1/incident-tasks/{task_id}/decision` | Bearer | Approve or reject (with reason) a requested action; never the requester (`incident.approve`) | - |
| GET | `/v1/hunt-library` | Bearer | Hunt library of this build: validated hunts with ATT&CK ids, required data and SHA-256 | - |
| POST | `/v1/cases/{case_id}/ioc-sets` | Bearer | Import an IOC set (CSV, STIX 2.1 indicators, MISP event); unusable entries are listed with reasons | - |
| GET | `/v1/cases/{case_id}/ioc-sets` | Bearer | IOC sets of a case | - |
| GET | `/v1/ioc-sets/{set_id}` | Bearer | An IOC set with its indicators and unsupported entries | - |
| POST | `/v1/cases/{case_id}/hunts` | Bearer | Create a hunt from the library, a query or an IOC set; the definition is fixed at creation | - |
| GET | `/v1/cases/{case_id}/hunts` | Bearer | Hunts of a case | - |
| GET | `/v1/hunts` | Bearer | Hunts of every case the caller is a member of | - |
| GET | `/v1/hunts/{hunt_id}` | Bearer | A hunt: definition, state, notes and last run | - |
| POST | `/v1/hunts/{hunt_id}/runs` | Bearer | Run over the case's recorded data; `no_data` when the needed data is absent | - |
| GET | `/v1/hunts/{hunt_id}/runs` | Bearer | Runs of a hunt (summaries without matches) | - |
| GET | `/v1/hunt-runs/{run_id}` | Bearer | A run with its matches, coverage and the data it examined | - |
| POST | `/v1/hunts/{hunt_id}/notes` | Bearer | Add a note | - |
| POST | `/v1/hunts/{hunt_id}/conclude` | Bearer | Conclude (confirmed, refuted, inconclusive) with a rationale; needs a recorded run | - |
| POST | `/v1/hunts/{hunt_id}/reopen` | Bearer | Reopen a concluded hunt, with a reason | - |
| POST | `/v1/hunts/{hunt_id}/escalate` | Bearer | Open an incident (category `hunt`) in the same case and link it | - |
| GET | `/v1/cases/{case_id}/attack-coverage` | Bearer | ATT&CK techniques hunted or detected in a case (absence is not evidence) | - |
| GET | `/v1/collection-profiles` | Bearer | Reviewed collection profiles of this build (file globs only, SHA-256 per file) | - |
| POST | `/v1/endpoint-enrollment-tokens` | Bearer | Create a single-use, expiring enrollment token, shown once, with the job public key (admin) | - |
| GET | `/v1/endpoint-enrollment-tokens` | Bearer | Enrollment tokens and their state; never the token (admin) | - |
| POST | `/v1/endpoint-enrollment-tokens/{token_id}/revoke` | Bearer | Revoke an enrollment token (admin) | - |
| GET | `/v1/endpoints` | Bearer | Enrolled endpoints, last heartbeat, status online/offline/revoked | - |
| GET | `/v1/endpoints/{endpoint_id}` | Bearer | One endpoint | - |
| POST | `/v1/endpoints/{endpoint_id}/revoke` | Bearer | Revoke an endpoint with a reason; its credential stops working at once (admin) | - |
| POST | `/v1/cases/{case_id}/collections` | Bearer | Request a signed collection of one reviewed profile from an endpoint into the case | - |
| GET | `/v1/cases/{case_id}/collections` | Bearer | Collections of a case | - |
| GET | `/v1/collections` | Bearer | Collections of every case the caller is a member of | - |
| GET | `/v1/collections/{job_id}` | Bearer | A collection: state, files received as evidence, manifest, events | - |
| POST | `/v1/collections/{job_id}/decision` | Bearer | Approve or reject a collection that needs approval; never the requester; a rejection needs a note | - |
| POST | `/v1/collections/{job_id}/cancel` | Bearer | Cancel an unfinished collection, with a note | - |
| POST | `/v1/agent/enroll` | none (token in body) | Endpoint agent: enroll with a single-use token; returns the endpoint credential once | rate:login |
| POST | `/v1/agent/heartbeat` | Endpoint credential | Endpoint agent: heartbeat | rate:agent |
| GET | `/v1/agent/jobs` | Endpoint credential | Endpoint agent: signed jobs ready for this endpoint (marks them delivered) | rate:agent |
| POST | `/v1/agent/jobs/{job_id}/artifacts` | Endpoint credential | Endpoint agent: upload one file (octet-stream; `path`, `declared_sha256`, `mtime`); the path must belong to the profile | rate:agent |
| POST | `/v1/agent/jobs/{job_id}/complete` | Endpoint credential | Endpoint agent: finish with a manifest; a mismatch with the files received fails the job | rate:agent |
| GET | `/v1/retention` | Bearer | Retention policy and every case's retention status, metadata only (admin) | - |
| GET | `/v1/cases/{case_id}/legal-hold` | Bearer | Legal hold state and append-only history (members; admins) | - |
| POST | `/v1/cases/{case_id}/legal-hold` | Bearer | Place or release a legal hold with a reason (admin) | - |
| POST | `/v1/cases/{case_id}/disposals` | Bearer | Request disposal of an eligible closed case's evidence bytes (admin) | - |
| GET | `/v1/disposals` | Bearer | Disposal requests and their state (admin) | - |
| GET | `/v1/disposals/{request_id}` | Bearer | A disposal request, its events and, once executed, its certificate (admin) | - |
| POST | `/v1/disposals/{request_id}/decision` | Bearer | Approve or reject (with reason); never the requester (admin) | - |
| POST | `/v1/disposals/{request_id}/execute` | Bearer | Record every item with its hash, then remove the bytes; re-run removes leftovers (admin) | - |
| GET | `/v1/users` | Bearer | List accounts (admin) | - |
| POST | `/v1/users` | Bearer | Create an account (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/role` | Bearer | Set the single role of an account (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/disable` | Bearer | Disable an account and revoke its sessions (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/enable` | Bearer | Re-enable an account (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/revoke-sessions` | Bearer | Revoke every session of an account (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/reset-password` | Bearer | Set a new password for an account (admin) | rate:sensitive |
| POST | `/v1/users/{subject_id}/mfa/reset` | Bearer | Remove an account's second factor (lost device) and end its sessions (admin) | rate:sensitive |
| GET | `/v1/users/{subject_id}/identities` | Bearer | Single sign-on identities linked to an account (admin) | - |
| POST | `/v1/users/{subject_id}/identities` | Bearer | Link a provider identity (issuer, sub) to an account (admin) | rate:sensitive |
| POST | `/v1/identities/{identity_id}/unlink` | Bearer | Unlink a single sign-on identity (admin) | rate:sensitive |
| GET | `/v1/cases` | Bearer | Cases the caller is a member of, with their current status | - |
| POST | `/v1/cases` | Bearer | Create a case (the creator becomes its first member) | - |
| GET | `/v1/cases/{case_id}` | Bearer | Get a case: current state and its full append-only change history | - |
| POST | `/v1/cases/{case_id}/update` | Bearer | Change the status, name or description of a case (appended to its history; nothing is overwritten) | rate:sensitive |
| GET | `/v1/cases/{case_id}/activity` | Bearer | Audit-chain entries concerning this case (members) | - |
| GET | `/v1/dashboard` | Bearer | Operational summary over the caller's own cases (recorded data only) | - |
| GET | `/v1/cases/{case_id}/members` | Bearer | List case members | - |
| POST | `/v1/cases/{case_id}/members` | Bearer | Grant case access (creator or admin) | rate:sensitive |
| DELETE | `/v1/cases/{case_id}/members/{subject_id}` | Bearer | Revoke case access (creator or admin) | rate:sensitive |
| POST | `/v1/cases/{case_id}/evidence` | Bearer | Ingest evidence as application/octet-stream. Optional triage=full requires ENGINE_SUBMIT and adds triage_status and triage_request_id to the 201 response. Check status separately from acquisition | rate:sensitive, pre-check before body, octet-stream upload |
| GET | `/v1/cases/{case_id}/evidence` | Bearer | List evidence of a case | - |
| GET | `/v1/evidence/{evidence_id}` | Bearer | Evidence metadata and hashes | - |
| POST | `/v1/evidence/{evidence_id}/verify` | Bearer | Re-hash the stored evidence and record the result (quarantines on mismatch) | rate:sensitive |
| GET | `/v1/evidence/{evidence_id}/custody` | Bearer | Chain-of-custody history | - |
| GET | `/v1/evidence/{evidence_id}/custody/verification` | Bearer | Verify the custody hash chain against the external anchors | - |
| GET | `/v1/audit/events` | Bearer | Browse the global audit chain, newest first (admin) | - |
| GET | `/v1/audit/verification` | Bearer | Verify the global audit chain (admin) | - |
| POST | `/v1/evidence/{evidence_id}/analyses` | Bearer | Enqueue an analysis job (executed later by an isolated worker; this process never runs tools) | rate:sensitive, pre-check before body |
| GET | `/v1/jobs/{job_id}` | Bearer | Job status (durable; survives restarts) | - |
| POST | `/v1/jobs/{job_id}/cancel` | Bearer | Request cancellation (immediate if queued; a running job is stopped by its worker) | rate:sensitive, pre-check before body |
| GET | `/v1/evidence/{evidence_id}/jobs` | Bearer | Analysis jobs of an evidence item | - |
| GET | `/v1/evidence/{evidence_id}/analyses` | Bearer | Recorded analysis runs for an evidence item | - |
| GET | `/v1/analyses/{run_id}/observations` | Bearer | Artifacts: what the tool reported, verbatim, paged | - |
| POST | `/v1/cases/{case_id}/findings` | Bearer | Create a finding that cites observations (provenance) | - |
| GET | `/v1/cases/{case_id}/findings` | Bearer | Findings with review state | - |
| POST | `/v1/findings/{finding_id}/reviews` | Bearer | Review a finding (a different member than its author) | - |
| POST | `/v1/cases/{case_id}/reports` | Bearer | Generate a report from recorded data | rate:sensitive |
| GET | `/v1/cases/{case_id}/reports` | Bearer | Reports of a case | - |
| GET | `/v1/reports/{report_id}` | Bearer | A report with its JSON content | - |
| GET | `/v1/reports/{report_id}/download` | Bearer | Download as JSON or PDF (attachment) | rate:sensitive |
| POST | `/v1/cases/{case_id}/graph/requests` | Bearer | Queue a correlation of the case's recorded artifacts (computed later by a worker; never in this process) | rate:sensitive |
| GET | `/v1/graph/requests/{request_id}` | Bearer | State of a correlation request | - |
| GET | `/v1/cases/{case_id}/graph/runs` | Bearer | Completed and failed correlation runs (inputs digest, rule versions, skipped inputs) | - |
| GET | `/v1/cases/{case_id}/graph/status` | Bearer | Freshness of the case graph: `not_computed`/`current`/`stale`, latest run, row counts per freshness status | - |
| GET | `/v1/cases/{case_id}/artifacts` | Bearer | Normalized artifacts, paged | - |
| GET | `/v1/artifacts/{artifact_id}` | Bearer | One artifact with its verbatim source records | - |
| GET | `/v1/artifacts/{artifact_id}/provenance` | Bearer | Evidence, analysis run, tool/version and source observations behind an artifact | - |
| GET | `/v1/cases/{case_id}/entities` | Bearer | Entities (groups of artifacts matched by a rule) | - |
| GET | `/v1/entities/{entity_id}` | Bearer | An entity with its member artifacts and relationships | - |
| GET | `/v1/cases/{case_id}/relationships` | Bearer | Correlations (not proof of causation); each cites its rule and supporting artifacts | - |
| GET | `/v1/relationships/{relationship_id}` | Bearer | A relationship with supporting artifacts and sources | - |
| GET | `/v1/cases/{case_id}/timeline` | Bearer | Deterministic, bounded timeline: dated entries in explicit order, undated/uncertain listed apart (not causation) | - |
| GET | `/v1/engine/agents` | Bearer | Registered agents with their declared capabilities, schemas and status (only agents that really exist) | - |
| GET | `/v1/engine/tools` | Bearer | Registered tools: schemas, permission requirements, restrictions and current availability | - |
| GET | `/v1/engine/tools/{tool_id}/status` | Bearer | Availability of one tool (available / degraded / unavailable / missing_dependency / worker_unavailable / disabled_by_policy) with the reason | - |
| POST | `/v1/cases/{case_id}/engine/requests` | Bearer | Submit an investigation request (task graph); recorded only, executed by the engine runner | rate:sensitive, pre-check before body |
| POST | `/v1/cases/{case_id}/engine/investigations` | Bearer | Submit ONE investigation for 1..3 evidence items: the engine plans verify -> classify -> PDF triage / disk partition pipeline by type; returns the recorded request plus `plan` (planned and unplanned capabilities with reasons) | rate:sensitive, pre-check before body |
| GET | `/v1/engine/director/goals` | Bearer | Goals the rule-based Director can plan (no model is used) | |
| POST | `/v1/cases/{case_id}/engine/assistant` | Bearer | Search ten recent requests or a single case request by request_id. Use view=gaps for manager coverage or view=hunts without request_id for case hunts. The case creator can supply consent_provider and consent_model. Optional ai_team=true requests up to three model calls and returns ai_reviews. See docs/ASSISTANT.md | |
| POST | `/v1/cases/{case_id}/engine/director/preview` | Bearer | Validate goal, limits, evidence scope and task permissions without queuing. Same input as director, including optional team_review (six additional tasks) | |
| POST | `/v1/cases/{case_id}/engine/director` | Bearer | State a goal (an id, or a sentence mapped to one by keyword rules) and submit the budgeted task graph the Director plans: only the capabilities the goal needs, task and time budgets, refused (not truncated) when over budget; returns the recorded request plus `plan` with a `director` block | rate:sensitive, pre-check before body |
| GET | `/v1/engine/requests/{request_id}/progress` | Bearer | How far a request has got: counts per state, skipped branches (not failures), failures, percent | |
| GET | `/v1/engine/requests/{request_id}/verification` | Bearer | The Verifier's record for a finished request: every finding checked for evidence, hash, run, tool, rule and rating (problems block the report) | |
| GET | `/v1/engine/requests/{request_id}/advice` | Bearer | Proposed next steps (hunts, playbooks, collection profiles, offline IOC list) from a finished request; proposals only, nothing is created or run | |
| GET | `/v1/cases/{case_id}/engine/requests` | Bearer | Execution history of the case (newest first) | - |
| GET | `/v1/engine/requests/{request_id}/report` | Bearer | Investigation report of a finished request (json, html or pdf), built only from recorded results | rate:sensitive |
| POST | `/v1/engine/requests/{request_id}/findings/{item_id}/review` | Bearer | Analyst review of one finding of a finished request (appended to the audit chain; the finding is not altered) | rate:sensitive, pre-check before body |
| GET | `/v1/engine/requests/{request_id}/finding-reviews` | Bearer | Review history of the findings of a request, per finding id | - |
| GET | `/v1/engine/requests/{request_id}` | Bearer | Status of a request, its tasks and, when finished, the consolidated result | - |
| POST | `/v1/engine/requests/{request_id}/cancel` | Bearer | Ask for cancellation; the runner stops running tasks and cancels the rest | rate:sensitive, pre-check before body |
| GET | `/v1/engine/tasks/{task_id}` | Bearer | One task: state, result, error and its hash-chained event history | - |

Jobs: `POST /v1/evidence/{id}/analyses` validates, authorizes and **enqueues** a durable job (`202`); it executes nothing.
A separate worker process claims it (see `docs/spec/WORKER.md`). Poll `GET /v1/jobs/{job_id}`; status is one of `queued`,
`running`, `cancelling`, `succeeded`, `failed`, `cancelled`. `succeeded` means a run was recorded with status `completed`;
a recorded run that timed out, was killed, produced unparsable output or failed an integrity check makes the job `failed`
(`run_id` still points at the recorded run). `error.reason` is an Ravnir-chosen code, never tool output. Jobs are visible
only to members of the evidence's case (unknown ids look the same as foreign ones) and survive restarts. Submitting the
same evidence+tool again while a job is active returns that job (no duplicate execution). Clients choose only the
evidence and a tool NAME from the server allowlist; unknown or planned tools are refused with `422` at submission;
executables, images, profiles, paths and arguments cannot be sent. `POST /v1/jobs/{id}/cancel` cancels a queued job
immediately and asks the worker to stop a running one. The queue is bounded (`503 queue_full`). If no worker has reported
recently, `GET /v1/tools` shows the tool as `state: "unknown"` (never "available"): the API process does not probe tools.
Evidence graph (Phase 8, `docs/spec/GRAPH.md`): `POST /v1/cases/{id}/graph/requests` (`202`) only records an authorized,
bounded request (`503 queue_full` beyond the pending limit; identical pending requests are returned, not duplicated); the
worker computes the graph. Poll `GET /v1/graph/requests/{id}` (`pending|succeeded|failed`). All graph reads are examiner-only
and case-scoped (foreign ids look like missing ones; admin has no graph permission). Provenance responses are an allowlist:
no worker host, rootfs digest or storage path. Phase 10: `POST /v1/evidence/{id}/analyses` accepts tool `sleuthkit` for raw ext2/3/4 images (kind `ext_fs`); other kinds fail the job as `unsupported_file_type`. Artifacts of type `filesystem_timestamp` and entities of type `fs_entry_state` appear in the existing graph endpoints (no new endpoint). Phase 9: every graph row carries a `freshness` object (`current|stale|superseded|source_unavailable` with reasons and the latest run id); list endpoints (artifacts, entities, relationships, timeline) omit `superseded` and `source_unavailable` rows unless `include_history=true`; rows fetched by id are always returned with their status. Timeline `start`/`end` must be UTC ISO-8601 with `Z`/offset.
Uploads: `POST /v1/cases/{id}/evidence?filename=..&source_description=..&declared_sha256=..` with
`Content-Type: application/octet-stream`; the body is streamed to a private spool directory with a hard size cap and
handed to the normal ingest path (hashing, read-only storage, custody). Membership is checked **before** any byte is read.

## Error contract
Every error is `{"error": {"code", "message", "request_id"}}`. `401 authentication_required` (with
`WWW-Authenticate: Bearer`), `403 access_denied` (role missing, not a member **and** unknown id are indistinguishable),
`404 not_found`, `413 payload_too_large`, `415 unsupported_media_type`, `422 validation_error`, `429 rate_limited`
(`Retry-After`), `409 integrity_failure`, `503 tool_unavailable|busy|not_ready`, `500 internal_error` (generic; details
only in the server log, never credentials, tokens, bodies or query strings).

## Security controls (tests: tests/api/test_api_security.py, test_api_transport.py, test_api_workflow.py)
| Control | Detail |
|---|---|
| Authn/authz | bearer session on every non-public endpoint; service-level RBAC + case membership; role matrix test over every service method |
| IDOR / traversal | path ids must match `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`; ids are only ever database keys, never paths; stored evidence paths come from UUIDs; hostile filenames are sanitised by ingest |
| Input validation | strict pydantic models (`extra=forbid`), JSON size cap, exact content types, unknown/repeated query parameters rejected, field limits |
| Rate limits | login per IP and per username, sensitive operations per subject, global per IP; in-memory sliding window, bounded keys, `Retry-After`; login concurrency cap (Argon2 is expensive) |
| Client address | `X-Forwarded-For` is honoured **only** from `ARGUS_TRUSTED_PROXIES`, right-most-untrusted hop; uvicorn proxy header rewriting is disabled |
| Transport | HTTPS directly (`ARGUS_API_TLS_CERT_FILE/KEY_FILE`, key must be `0600`) or a declared TLS-terminating proxy (`ARGUS_API_TLS_TERMINATED_UPSTREAM=1` + `ARGUS_TRUSTED_PROXIES`). Plain HTTP only on loopback; production refuses anything else; HSTS when secure |
| Hosts / CORS | `Host` allow-list (required in production, no wildcards); CORS only for listed origins (https in production), no credentials mode |
| Headers | `no-store`, `nosniff`, restrictive CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, no `Server` banner, `X-Request-ID` |
| Logging | method, route name, status, duration, request id, actor id, client IP; never headers, bodies or query strings |
| Information leakage | readiness/health reveal nothing; tool status hides error text (server paths) from non-admins; OpenAPI contains no secrets |

## Configuration
See `.env.example` (API section) and `services/api/argus_api/settings.py`. All limits are environment variables with bounds.

## Deployment instructions
1. Prepare the database and accounts as in docs/spec/AUTHENTICATION.md (PostgreSQL + TLS, migrations 0001-0003, grants, psycopg).
2. Choose ONE transport: (a) direct TLS: set `ARGUS_API_TLS_CERT_FILE` and `_KEY_FILE`; or (b) a reverse proxy (nginx/Caddy/HAProxy/cloud LB) that terminates TLS 1.2+ and forwards to the API on a private interface: set `ARGUS_API_TLS_TERMINATED_UPSTREAM=1`, `ARGUS_TRUSTED_PROXIES=<proxy address/CIDR>`; the proxy must **overwrite** (not append to) `X-Forwarded-For`, enforce a body-size limit at least as large as `ARGUS_MAX_UPLOAD_BYTES`, and must not be reachable from untrusted networks bypassing it.
3. Set `ARGUS_ENV=production`, `ARGUS_AUTH=session`, `ARGUS_ALLOWED_HOSTS=<public host names>`, and `ARGUS_CORS_ORIGINS=https://<frontend origin>` if a browser frontend is served from another origin.
4. Run one worker process (rate limits and jobs are per process). Run as a dedicated unprivileged user with private data/spool directories.
5. Smoke test: `GET /healthz`, `GET /readyz`, an unauthenticated `GET /v1/cases` (must be 401), then a login.
The runtime (starlette, uvicorn, pydantic) was tested here with system packages; the dependency pins in `requirements/api.txt` are unverified guesses.

## Phase 11 additions (no new endpoint)
`GET /v1/tools` lists `sleuthkit_mmls` (kinds `["mbr_disk"]`). Result quality is read through existing endpoints: observations `fls:quality` / `mmls:quality` (`/v1/analyses/{id}/observations`), the artifact attribute `listing` (`filesystem_timestamp`) or `table_quality` (`disk_partition`, filter `type=disk_partition`), and the per-run limitation lines in `GET /v1/reports/{id}` content. `completeness_verified` is always `false`. Graph schema is 4 (older graph runs show `stale`/`version_changed` until recomputed).

## Remaining limitations (not hidden)
- **Not production-ready.** TLS was verified here only with a throw-away self-signed certificate on loopback; no external reverse proxy, load balancer, WAF or real certificate chain was exercised.
- Rate limiting and the job table are **per process and in memory**: use one worker, or add a shared limiter at the proxy. Jobs are lost on restart.
- Analysis runs in a thread pool inside the API process with the existing isolation (rlimits, no network namespace), which is **not a full sandbox** (docs/spec/ANALYSIS.md). A separate worker/container is future work.
- No MFA/SSO, no idle session timeout, no per-account lockout notification; `PostgresRepository` still has not been run with a real `psycopg` driver here.
- No pagination beyond `limit/offset` on a few lists, no ETag/conditional requests, no WebSocket/streaming progress.
- The API has no frontend; browser integration (token storage, CSP for the UI origin) must be designed with it.

## Phase 12 additions
`POST /v1/evidence/{id}/analyses` accepts an optional `partition_artifact_id` (pattern `^[A-Za-z0-9._-]+$`, max 128), REQUIRED for tool `sleuthkit_fls_partition` and refused for other tools; unknown fields such as a free-form `offset` are refused. `JobOut` and job reads return `partition_artifact_id`. Same auth, case-level authorization and async job pattern: 401 unauthenticated, 403 without case access (including an admin without access), 422 for every refused request (missing, malformed, unknown or cross-case/cross-evidence artifact, unusable partition metadata; the reason is audited and a missing and a cross-case id are indistinguishable), 202 for an accepted job; a duplicate of the same (evidence, tool, partition) returns the existing job. Rejections found by the worker (e.g. `overlapping_partitions`) appear as a failed job with `error.reason` and create no artifacts. `GET /v1/tools` lists `sleuthkit_fls_partition` (kinds `["mbr_disk"]`). No synchronous run: the tool requires a worker.

## Phase 13 additions
No new endpoint and no new request fields (`args`, `offset`, `crosscheck` are rejected with 422). Existing observation and artifact endpoints now return `fls:states`, `fls:crosscheck` and `filesystem_entry` artifacts. Authorization and case scoping are unchanged (403 for other cases and other roles). The report states the counts per state and "Recovered file content: 0".


## Phase 14 additions
`GET /v1/cases/{case_id}/timeline` (permission GRAPH_READ, case-scoped; 403 for other cases/roles, 401 without a token). New optional query parameters: `limit` (1-1000, default 200), `offset` (0-100000), `undated_limit`, `undated_offset`; `start`/`end` UTC bounds, `evidence_id`, `include_history` as before. Invalid values (non-integers, out of range, `start` after `end`, bad UTC text) are 422; (Phase 15: the 250000-candidate refusal of Phase 14 is REMOVED; see "Phase 15 additions" below.) Response additions: `sorting`, `limitations`, `totals` (all matches per section) and `paging`; every entry adds `interpretation`, `recorded_resolution`, `normalizer(_version)`, `job_id`, `partition_start_sector`, `partition_artifact_id`, `quality`, `allocation`, `limitations`, `same_instant_count` (dated). `unanchored` now also lists `filesystem_entry` artifacts as `no_time_attributed`. Entities of the new types `fs_listing_entry` and `disk_partition` appear in the existing entity endpoints. No new endpoint; no new request body fields.


## Phase 15 additions (timeline paging; no new endpoint, no migration)
`GET /v1/cases/{case_id}/timeline` adds two optional query parameters: `cursor` (position in the dated `entries` section) and `undated_cursor` (position in `unanchored`). Cursors are opaque tokens taken from `paging.<section>.next_cursor` of a previous response. A cursor is bound to the case, the section and the query (`evidence_id`, `start`, `end`, `include_history`, timeline rule version); a malformed, altered, oversize (over 700 characters), wrong-section, wrong-case or wrong-query cursor, or a cursor combined with `offset` (resp. `undated_cursor` with `undated_offset`), is 422 with the single generic message "invalid or mismatched cursor". A cursor is NOT a capability: GRAPH_READ and case membership are checked on every request (401/403 as before). It is not secret and not signed (a 16-hex checksum only catches corruption), so anyone allowed to read the case can hand-make a position; that only moves where reading starts inside the same case and query.
Response: `paging.<section>` = `{limit, offset, next_offset, next_cursor}`. `next_offset` is only set when the section was requested WITHOUT a cursor; `next_cursor` is null on the last page. `limit`/`offset` paging is unchanged (`offset` 0-100000) and remains available; use cursors to walk large timelines. `totals` still counts all matches, computed by the database at request time. The Phase 14 refusal for more than 250000 candidates is removed: memory per request is bounded by the page size. Order is unchanged (UTC then artifact id; undated: evidence id, interpretation, artifact id).
Consistency (what is and is not promised): consecutive cursor pages are NOT a snapshot. For rows that exist, are visible and are not changed between requests, a cursor walk returns every row exactly once, in order, with no repeats or gaps, also across equal timestamps. Rows inserted ahead of the position are not shown by a later page (they sort before it); rows inserted after it are; a row that disappears or is superseded stops being returned; a row whose freshness changes is shown with its freshness at read time. `totals` at the time of a page may differ from the sum of earlier pages when the graph changed in between. Offset paging can shift, skip or repeat rows under the same changes.


## Phase 23 additions (agent & tool engine; migration 0010)
New endpoints under tag `engine` (all require a session; `engine.read` / `engine.submit`, examiner role, case membership): `GET /v1/engine/agents`, `GET /v1/engine/tools`, `GET /v1/engine/tools/{tool_id}/status`, `POST /v1/cases/{case_id}/engine/requests` (202), `GET /v1/cases/{case_id}/engine/requests`, `GET /v1/engine/requests/{request_id}`, `POST /v1/engine/requests/{request_id}/cancel` (202), `GET /v1/engine/tasks/{task_id}`, `GET /v1/engine/requests/{request_id}/report?format=json|html|pdf`. The API only records requests and the cancel flag; execution is done by the engine runner. See docs/spec/ENGINE.md.


## Case lifecycle, activity, audit browsing and dashboard (migration 0011)

- **Case lifecycle.** `POST /v1/cases/{case_id}/update` with `{"status"?: "open"|"in_progress"|"on_hold"|"closed", "name"?, "description"?, "note"?}`
  (permission `case.update`, examiners who are members). The `cases` row is never changed: each change is appended to `case_events`
  (append-only by trigger on PostgreSQL and SQLite) and mirrored into the audit chain as `case_updated` in the same transaction.
  `GET /v1/cases` and `GET /v1/cases/{id}` return the CURRENT values (`status`, `updated_at`, `updated_by`); the detail adds `history`.
  A submission whose values all equal the current ones is refused (`validation_error`), so the history holds real changes only.
- **Case activity.** `GET /v1/cases/{case_id}/activity?limit=&before_seq=` (members, `case.read`): audit entries whose object is the case,
  one of its evidence items or engine requests, or whose details name the case. Newest first, keyset paging on the audit `seq`.
- **Audit browsing.** `GET /v1/audit/events?limit=&before_seq=&action=&object_type=&actor=` (permission `audit.read`, admins only; examiners
  get 403). Exact-match filters with bound parameters. Verifying the chain stays `GET /v1/audit/verification`.
- **Dashboard.** `GET /v1/dashboard` (`case.read`): counts over the caller's own cases only (case status, evidence count/bytes/quarantined,
  investigations by status, the 10 most recent investigations, and findings by severity/unreviewed taken from the latest completed
  investigation of each case). Nothing is estimated; an admin who is a member of no case gets zeros.


## Licensing (migration 0012)

- `GET /v1/license` (any signed-in user): `state` (`active`, `expired`, `clock_rollback`, `unlicensed`, `invalid`, `development`), `writable`,
  the plan's `features`, the verified licence fields, and `usage` (seats in use, cases). The document itself and the signature are not returned.
- `POST /v1/license` `{"document": "<signed JSON>"}` (permission `license.manage`, admins). The signature and structure are verified against
  the build's trusted vendor keys before anything is recorded. Licences that are expired or not yet valid are refused (`422`).
  Installations are append-only (`license_installs`) and audited (`license_installed`).
- Enforcement is in the service (so the CLI and the API agree). In a read-only state, write operations fail with `403` and code
  `license_<state>`. A plan that lacks a feature, a full seat count or a reached case limit fails with `402` and code `license_feature`,
  `license_seats` or `license_cases`. Reading, integrity verification, audit, custody, account administration and licence
  installation are never blocked. Refusals are audited (`license_denied`). Details: docs/LICENSING.md.
