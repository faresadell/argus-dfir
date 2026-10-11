-- 0002: case membership, analysis runs, observations, findings, reviews, reports.
-- Applied inside a single transaction by scripts/pg_migrate.sh. Do not add BEGIN/COMMIT here.
-- Every table is append-only (row triggers block UPDATE/DELETE, statement triggers block TRUNCATE), like the
-- custody and audit tables of 0001. Timestamps and JSON are stored as TEXT so records commit to exact strings.

CREATE TABLE case_access_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  case_id     text NOT NULL REFERENCES cases(id),
  subject     text NOT NULL CHECK (length(subject) > 0),
  action      text NOT NULL CHECK (action IN ('grant','revoke')),
  by_actor    text NOT NULL CHECK (length(by_actor) > 0),
  at          text NOT NULL
);
CREATE INDEX case_access_events_lookup ON case_access_events (case_id, subject, id);
CREATE INDEX case_access_events_subject ON case_access_events (subject, id);

CREATE TABLE analysis_runs (
  id                     text PRIMARY KEY,
  case_id                text NOT NULL REFERENCES cases(id),
  evidence_id            text NOT NULL REFERENCES evidence_items(id),
  tool                   text NOT NULL CHECK (length(tool) > 0),
  tool_version           text NOT NULL,
  tool_path              text NOT NULL,
  adapter_version        text NOT NULL,
  status                 text NOT NULL CHECK (status IN ('completed','failed','timeout','output_limit','killed','invalid_integrity')),
  requested_by           text NOT NULL CHECK (length(requested_by) > 0),
  started_at             text NOT NULL,
  finished_at            text NOT NULL,
  evidence_sha256_before text NOT NULL CHECK (length(evidence_sha256_before) = 64),
  evidence_sha256_after  text NOT NULL CHECK (length(evidence_sha256_after) = 64),
  command_json           text NOT NULL,
  exit_code              integer,
  detected_type_json     text NOT NULL,
  limits_json            text NOT NULL,
  stderr_excerpt         text NOT NULL,
  error                  text NOT NULL,
  raw_output_sha256      text,
  observation_count      integer NOT NULL CHECK (observation_count >= 0),
  truncated              integer NOT NULL CHECK (truncated IN (0,1))
);
CREATE INDEX analysis_runs_evidence ON analysis_runs (evidence_id);
CREATE INDEX analysis_runs_case ON analysis_runs (case_id);

CREATE TABLE observations (
  id          text PRIMARY KEY,
  run_id      text NOT NULL REFERENCES analysis_runs(id),
  case_id     text NOT NULL REFERENCES cases(id),
  evidence_id text NOT NULL REFERENCES evidence_items(id),
  kind        text NOT NULL CHECK (length(kind) > 0),
  key         text NOT NULL CHECK (length(key) > 0),
  value       text NOT NULL,
  created_at  text NOT NULL
);
CREATE INDEX observations_run ON observations (run_id);

CREATE TABLE findings (
  id             text PRIMARY KEY,
  case_id        text NOT NULL REFERENCES cases(id),
  title          text NOT NULL CHECK (length(title) > 0),
  description    text NOT NULL,
  classification text NOT NULL CHECK (classification IN ('observation','hypothesis')),
  author         text NOT NULL CHECK (length(author) > 0),
  created_at     text NOT NULL
);
CREATE INDEX findings_case ON findings (case_id);

CREATE TABLE finding_observations (
  finding_id     text NOT NULL REFERENCES findings(id),
  observation_id text NOT NULL REFERENCES observations(id),
  PRIMARY KEY (finding_id, observation_id)
);

CREATE TABLE finding_reviews (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id text NOT NULL REFERENCES findings(id),
  reviewer   text NOT NULL CHECK (length(reviewer) > 0),
  decision   text NOT NULL CHECK (decision IN ('confirmed','rejected')),
  comment    text NOT NULL,
  at         text NOT NULL
);
CREATE INDEX finding_reviews_finding ON finding_reviews (finding_id, id);

CREATE TABLE reports (
  id             text PRIMARY KEY,
  case_id        text NOT NULL REFERENCES cases(id),
  generated_by   text NOT NULL CHECK (length(generated_by) > 0),
  generated_at   text NOT NULL,
  content_json   text NOT NULL,
  content_sha256 text NOT NULL CHECK (length(content_sha256) = 64)
);
CREATE INDEX reports_case ON reports (case_id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['case_access_events','analysis_runs','observations','findings',
                           'finding_observations','finding_reviews','reports'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_no_truncate', t);
  END LOOP;
END $$;
