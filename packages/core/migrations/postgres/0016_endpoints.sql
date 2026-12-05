-- 0016: endpoint fleet and signed collection jobs (docs/ENDPOINTS.md). Six APPEND-ONLY tables: enrollment tokens and their revocations,
-- endpoints and their revocations, collection jobs and their events. Tokens and credentials are stored only as SHA-256. One token enrolls at
-- most one endpoint (UNIQUE). `endpoint_status` (last heartbeat) is the one mutable table: operational state, not a record.
-- Applied by scripts/pg_migrate.sh.

CREATE TABLE endpoint_enrollment_tokens (
  id           text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  token_sha256 text NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
  label        text NOT NULL CHECK (length(btrim(label)) > 0),
  created_by   text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at   text NOT NULL,
  expires_at   text NOT NULL
);

CREATE TABLE endpoint_token_revocations (
  token_id   text PRIMARY KEY REFERENCES endpoint_enrollment_tokens(id),
  revoked_by text NOT NULL CHECK (length(btrim(revoked_by)) > 0),
  at         text NOT NULL
);

CREATE TABLE endpoints (
  id                  text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  enrollment_token_id text NOT NULL UNIQUE REFERENCES endpoint_enrollment_tokens(id),
  credential_sha256   text NOT NULL UNIQUE CHECK (credential_sha256 ~ '^[0-9a-f]{64}$'),
  hostname            text NOT NULL CHECK (length(btrim(hostname)) > 0),
  os                  text NOT NULL CHECK (os IN ('linux','windows','macos')),
  arch                text NOT NULL,
  agent_version       text NOT NULL,
  enrolled_at         text NOT NULL
);

CREATE TABLE endpoint_revocations (
  endpoint_id text PRIMARY KEY REFERENCES endpoints(id),
  reason      text NOT NULL CHECK (length(btrim(reason)) > 0),
  revoked_by  text NOT NULL CHECK (length(btrim(revoked_by)) > 0),
  at          text NOT NULL
);

CREATE TABLE endpoint_status (
  endpoint_id   text PRIMARY KEY REFERENCES endpoints(id),
  last_seen     text NOT NULL,
  agent_version text NOT NULL,
  info_json     text NOT NULL CHECK (info_json::jsonb IS NOT NULL)
);

CREATE TABLE collection_jobs (
  id                text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  case_id           text NOT NULL REFERENCES cases(id),
  endpoint_id       text NOT NULL REFERENCES endpoints(id),
  profile_id        text NOT NULL,
  profile_version   text NOT NULL,
  profile_sha256    text NOT NULL CHECK (profile_sha256 ~ '^[0-9a-f]{64}$'),
  reason            text NOT NULL CHECK (length(btrim(reason)) > 0),
  requires_approval integer NOT NULL CHECK (requires_approval IN (0,1)),
  requested_by      text NOT NULL CHECK (length(btrim(requested_by)) > 0),
  requested_at      text NOT NULL,
  expires_at        text NOT NULL,
  signed_json       text NOT NULL CHECK (signed_json::jsonb IS NOT NULL),
  signature         text NOT NULL
);
CREATE INDEX collection_jobs_case ON collection_jobs (case_id);
CREATE INDEX collection_jobs_endpoint ON collection_jobs (endpoint_id);

CREATE TABLE collection_job_events (
  id          bigserial PRIMARY KEY,
  job_id      text NOT NULL REFERENCES collection_jobs(id),
  kind        text NOT NULL CHECK (kind IN ('approved','rejected','cancelled','delivered','artifact','completed','failed')),
  detail_json text NOT NULL CHECK (detail_json::jsonb IS NOT NULL),
  actor       text NOT NULL CHECK (length(btrim(actor)) > 0),
  at          text NOT NULL
);
CREATE INDEX collection_job_events_job ON collection_job_events (job_id, id);

CREATE FUNCTION argus_fleet_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER endpoint_enrollment_tokens_append_only BEFORE UPDATE OR DELETE ON endpoint_enrollment_tokens FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoint_enrollment_tokens_no_truncate BEFORE TRUNCATE ON endpoint_enrollment_tokens FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoint_token_revocations_append_only BEFORE UPDATE OR DELETE ON endpoint_token_revocations FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoint_token_revocations_no_truncate BEFORE TRUNCATE ON endpoint_token_revocations FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoints_append_only BEFORE UPDATE OR DELETE ON endpoints FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoints_no_truncate BEFORE TRUNCATE ON endpoints FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoint_revocations_append_only BEFORE UPDATE OR DELETE ON endpoint_revocations FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER endpoint_revocations_no_truncate BEFORE TRUNCATE ON endpoint_revocations FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER collection_jobs_append_only BEFORE UPDATE OR DELETE ON collection_jobs FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER collection_jobs_no_truncate BEFORE TRUNCATE ON collection_jobs FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER collection_job_events_append_only BEFORE UPDATE OR DELETE ON collection_job_events FOR EACH ROW EXECUTE FUNCTION argus_fleet_append_only();
CREATE TRIGGER collection_job_events_no_truncate BEFORE TRUNCATE ON collection_job_events FOR EACH STATEMENT EXECUTE FUNCTION argus_fleet_append_only();
