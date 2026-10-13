-- Least-privilege grants for the application role. Run by an administrator AFTER migrations:
--
--   psql -X -v ON_ERROR_STOP=1 -v app_role=argus_app -f deploy/postgres/grants.sql
--
-- The role itself is created by the operator (with a password from the secret store; never in git):
--   CREATE ROLE argus_app LOGIN PASSWORD '<from your secret manager>' NOSUPERUSER NOCREATEDB NOCREATEROLE;
--
-- The application role must NOT own the tables: ownership would let it DISABLE the append-only triggers.
-- Tables are owned by the migration/administrator role.

REVOKE ALL ON cases, evidence_items, integrity_checks, custody_events, audit_log, schema_migrations,
  case_access_events, analysis_runs, observations, findings, finding_observations, finding_reviews, reports,
  auth_users, auth_user_events, auth_sessions, auth_session_revocations, auth_login_attempts,
  analysis_jobs, analysis_job_events, analysis_run_provenance, run_raw_outputs, worker_status_events
  FROM :"app_role";

GRANT SELECT, INSERT ON cases, integrity_checks, custody_events, audit_log TO :"app_role";
GRANT SELECT, INSERT ON evidence_items TO :"app_role";
-- Only the quarantine flag may be updated; every other column is immutable (also enforced by trigger).
GRANT UPDATE (state) ON evidence_items TO :"app_role";
GRANT SELECT ON schema_migrations TO :"app_role";
-- Analysis workflow (migration 0002): append-only for everyone, the application role included.
GRANT SELECT, INSERT ON case_access_events, analysis_runs, observations, findings, finding_observations, finding_reviews, reports TO :"app_role";
-- Authentication (migration 0003): append-only. The password hash lives in auth_user_events; protect SELECT on it.
GRANT SELECT, INSERT ON auth_users, auth_user_events, auth_sessions, auth_session_revocations, auth_login_attempts TO :"app_role";
-- Identity sequences are needed for INSERT on case_access_events and finding_reviews.
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO :"app_role";

-- Durable analysis queue (migration 0004): append-only for everyone, the application and worker roles included.
GRANT SELECT, INSERT ON analysis_jobs, analysis_job_events, analysis_run_provenance, run_raw_outputs,
  worker_status_events TO :"app_role";
