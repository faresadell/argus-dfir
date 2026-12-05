-- Privileges of the analysis worker role (group role argus_worker; see roles.sql). Run by an administrator AFTER migrations
-- and roles.sql:   psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/grants_worker.sql
-- The worker claims and finishes jobs, records results/provenance/raw-output index/status, and appends custody and audit
-- entries (integrity checks, claims). It cannot create cases, evidence or jobs, cannot touch findings, reports, sessions or
-- membership, and it has NO privilege on auth_user_events.password_hash (only the columns needed to re-authorize a requester).

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM argus_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM argus_worker;

GRANT SELECT ON cases, case_events, evidence_items, case_access_events, analysis_jobs, analysis_job_inputs, schema_migrations, auth_users TO argus_worker;
GRANT SELECT (id, subject_id, action, roles_json, at) ON auth_user_events TO argus_worker;
GRANT SELECT, INSERT ON integrity_checks, custody_events, audit_log, analysis_job_events TO argus_worker;
GRANT UPDATE (state) ON evidence_items TO argus_worker;     -- quarantine on an integrity failure
GRANT SELECT ON evidence_disposals TO argus_worker;          -- disposed evidence is refused before any byte is read
GRANT INSERT ON analysis_runs, observations, analysis_run_provenance, run_raw_outputs, worker_status_events TO argus_worker;
GRANT SELECT ON analysis_runs, analysis_run_provenance, run_raw_outputs TO argus_worker;     -- the result transaction reads back what it wrote; the orphan sweeper asks which runs have recorded raw output
-- Evidence graph (migration 0006): the worker reads recorded observations/requests and writes graph results (one transaction).
GRANT SELECT ON observations, graph_requests TO argus_worker;
GRANT SELECT, INSERT ON graph_runs, artifacts, artifact_sources, entities, entity_artifacts, relationships, relationship_support TO argus_worker;
-- Agent & tool engine (migration 0010): the runner leases requests, moves tasks and appends events; it cannot create requests or tasks.
GRANT SELECT ON engine_requests, engine_tasks TO argus_worker;
GRANT SELECT, INSERT ON engine_task_events TO argus_worker;
GRANT UPDATE (status, result_json, finished_at, lease_owner, lease_expires_at) ON engine_requests TO argus_worker;
GRANT UPDATE (state, attempt, agent_id, result_json, error_code, error_message, updated_at, started_at, finished_at) ON engine_tasks TO argus_worker;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO argus_worker;
