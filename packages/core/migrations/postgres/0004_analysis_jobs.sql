-- 0004: durable analysis job queue, run provenance, raw output index, worker status.
-- Applied inside a single transaction by scripts/pg_migrate.sh. Do not add BEGIN/COMMIT here.
-- Everything is append-only (row triggers block UPDATE/DELETE, statement triggers block TRUNCATE):
--   * a job is an immutable request (analysis_jobs); its state is the LAST row of analysis_job_events
--   * claim, heartbeat, cancel, retry and completion are new events; allowed transitions are enforced by the repository
--     inside the same transaction (and the state names are constrained here)

CREATE TABLE analysis_jobs (
  id           text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
  case_id      text NOT NULL REFERENCES cases(id),
  evidence_id  text NOT NULL REFERENCES evidence_items(id),
  tool         text NOT NULL CHECK (length(tool) BETWEEN 1 AND 64),
  profile      text NOT NULL CHECK (length(profile) BETWEEN 1 AND 64),
  requested_by text NOT NULL CHECK (length(requested_by) > 0),
  created_at   text NOT NULL,
  max_attempts integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 10)
);
CREATE INDEX analysis_jobs_evidence ON analysis_jobs (evidence_id);
CREATE INDEX analysis_jobs_case ON analysis_jobs (case_id);

CREATE TABLE analysis_job_events (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id           text NOT NULL REFERENCES analysis_jobs(id),
  state            text NOT NULL CHECK (state IN ('queued','running','heartbeat','cancel_requested','cancelled','succeeded','failed')),
  at               text NOT NULL,
  actor            text NOT NULL CHECK (length(actor) > 0),
  worker           text,
  attempt          integer NOT NULL CHECK (attempt >= 0),
  lease_expires_at text,
  available_at     text,
  run_id           text REFERENCES analysis_runs(id),
  detail_json      text NOT NULL
);
CREATE INDEX analysis_job_events_job ON analysis_job_events (job_id, id);

CREATE TABLE analysis_run_provenance (
  run_id        text PRIMARY KEY REFERENCES analysis_runs(id),
  job_id        text NOT NULL UNIQUE REFERENCES analysis_jobs(id),   -- a job can produce at most ONE recorded run
  worker        text NOT NULL,
  attempt       integer NOT NULL CHECK (attempt >= 1),
  backend       text NOT NULL,
  rootfs_sha256 text NOT NULL,
  profile       text NOT NULL,
  isolation_json text NOT NULL
);

CREATE TABLE run_raw_outputs (
  run_id     text NOT NULL REFERENCES analysis_runs(id),
  stream     text NOT NULL CHECK (stream IN ('stdout','stderr')),
  relpath    text NOT NULL CHECK (relpath !~ '(^/|\.\.)'),
  size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
  sha256     text NOT NULL CHECK (length(sha256) = 64),
  truncated  integer NOT NULL CHECK (truncated IN (0,1)),
  PRIMARY KEY (run_id, stream)
);

CREATE TABLE worker_status_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  worker      text NOT NULL CHECK (length(worker) BETWEEN 1 AND 128),
  at          text NOT NULL,
  status_json text NOT NULL
);
CREATE INDEX worker_status_events_worker ON worker_status_events (worker, id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['analysis_jobs','analysis_job_events','analysis_run_provenance','run_raw_outputs',
                           'worker_status_events'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_no_truncate', t);
  END LOOP;
END $$;
