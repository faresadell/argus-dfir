-- Privileges of the API role (group role argus_api; see roles.sql). Run by an administrator AFTER migrations and roles.sql:
--   psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/grants_api.sql
-- The API authenticates and authorizes users, ingests evidence, enqueues/cancels jobs and reads results. It can NOT record
-- analysis results, provenance, raw-output index rows or worker status, and migration 0005 limits the job states it may write.
-- Tables are owned by the migration/administrator role, never by this role.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM argus_api;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM argus_api;

GRANT SELECT, INSERT ON cases, evidence_items, integrity_checks, custody_events, audit_log, case_access_events,
  findings, finding_observations, finding_reviews, reports,
  auth_users, auth_user_events, auth_sessions, auth_session_revocations, auth_login_attempts,
  analysis_jobs, analysis_job_events, analysis_job_inputs TO argus_api;
-- Only the quarantine flag may be updated; every other column is immutable (also enforced by trigger).
GRANT UPDATE (state) ON evidence_items TO argus_api;
-- Results written by workers: read only.
GRANT SELECT ON analysis_runs, observations, analysis_run_provenance, run_raw_outputs, worker_status_events,
  schema_migrations TO argus_api;
-- Evidence graph (migration 0006): the API only RECORDS a request; the worker computes and writes every graph row.
GRANT SELECT, INSERT ON graph_requests TO argus_api;
GRANT SELECT ON graph_runs, artifacts, artifact_sources, entities, entity_artifacts, relationships, relationship_support TO argus_api;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO argus_api;
-- Agent & tool engine (migration 0010): the API creates requests/tasks and the creation events, and may only set the cancel flag.
GRANT SELECT, INSERT ON engine_requests, engine_tasks, engine_task_events TO argus_api;
GRANT UPDATE (cancel_requested) ON engine_requests TO argus_api;
-- Case lifecycle (migration 0011): the API appends status/detail changes; never updates or deletes.
GRANT SELECT, INSERT ON case_events TO argus_api;
-- Licensing (migration 0012): the API appends licence installations; never updates or deletes.
GRANT SELECT, INSERT ON license_installs TO argus_api;
-- Incident response (migration 0013): append-only.
GRANT SELECT, INSERT ON incidents, incident_events, incident_tasks, incident_task_events TO argus_api;
-- Legal hold, retention and disposal (migration 0014): append-only.
GRANT SELECT, INSERT ON legal_holds, disposal_requests, disposal_events, evidence_disposals TO argus_api;
-- Threat hunting (migration 0015): append-only.
GRANT SELECT, INSERT ON ioc_sets, hunts, hunt_events, hunt_runs TO argus_api;
-- Endpoint fleet (migration 0016): append-only records; only the heartbeat row of endpoint_status is updated.
GRANT SELECT, INSERT ON endpoint_enrollment_tokens, endpoint_token_revocations, endpoints, endpoint_revocations,
  collection_jobs, collection_job_events TO argus_api;
GRANT SELECT, INSERT, UPDATE ON endpoint_status TO argus_api;
-- Second factor and single sign-on (migration 0017): append-only.
GRANT SELECT, INSERT ON auth_mfa_events, auth_mfa_uses, auth_external_identities, auth_external_identity_revocations,
  oidc_auth_requests, oidc_auth_request_uses TO argus_api;
