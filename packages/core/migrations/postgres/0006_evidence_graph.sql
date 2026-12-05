-- 0006 (Phase 8): evidence graph. Normalized artifacts, entities, relationships, with provenance, case isolation and append-only
-- semantics enforced by the database itself.
--
--  * Every graph row carries case_id and references its parents through COMPOSITE foreign keys (id, case_id): a row can never point at an
--    observation, run, evidence item, artifact or entity of another case, whatever the application does.
--  * Rows are append-only (same trigger as the rest of the schema). A graph "run" is written in ONE transaction by the worker; a
--    request has at most one succeeded run (partial unique index).
--  * Ids are deterministic (uuid5 computed by the application), so recomputation is idempotent: the application inserts with
--    ON CONFLICT DO NOTHING and the identical row is simply already there.
-- Applied inside one transaction by scripts/pg_migrate.sh.

ALTER TABLE evidence_items ADD CONSTRAINT evidence_items_id_case_uniq UNIQUE (id, case_id);
ALTER TABLE analysis_runs  ADD CONSTRAINT analysis_runs_id_case_uniq  UNIQUE (id, case_id);
ALTER TABLE observations   ADD CONSTRAINT observations_id_case_uniq   UNIQUE (id, case_id);

CREATE TABLE graph_requests (
  id           text PRIMARY KEY,
  case_id      text NOT NULL REFERENCES cases(id),
  requested_by text NOT NULL CHECK (length(requested_by) > 0),
  requested_at text NOT NULL,
  params_json  text NOT NULL
);
CREATE INDEX graph_requests_case ON graph_requests (case_id, requested_at);

CREATE TABLE graph_runs (
  id            text PRIMARY KEY,
  request_id    text NOT NULL REFERENCES graph_requests(id),
  case_id       text NOT NULL REFERENCES cases(id),
  worker        text NOT NULL CHECK (length(worker) > 0),
  status        text NOT NULL CHECK (status IN ('succeeded', 'failed')),
  started_at    text NOT NULL,
  finished_at   text NOT NULL,
  params_json   text NOT NULL,
  input_digest  text NOT NULL CHECK (length(input_digest) = 64),
  rule_versions_json text NOT NULL,
  counts_json   text NOT NULL,
  notes_json    text NOT NULL,
  error         text NOT NULL,
  UNIQUE (id, case_id)
);
CREATE UNIQUE INDEX graph_runs_one_success ON graph_runs (request_id) WHERE status = 'succeeded';
CREATE INDEX graph_runs_case ON graph_runs (case_id, finished_at);

CREATE TABLE artifacts (
  id                 text PRIMARY KEY,
  case_id            text NOT NULL REFERENCES cases(id),
  evidence_id        text NOT NULL,
  run_id             text,
  source_kind        text NOT NULL CHECK (source_kind IN ('observation', 'evidence_record')),
  schema_version     integer NOT NULL CHECK (schema_version >= 1),
  type               text NOT NULL CHECK (length(type) > 0),
  attrs_json         text NOT NULL,
  time_json          text,
  raw_json           text NOT NULL,
  normalizer         text NOT NULL CHECK (length(normalizer) > 0),
  normalizer_version text NOT NULL,
  tool               text NOT NULL,
  tool_version       text NOT NULL,
  record_ref         text,
  fingerprint        text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  graph_run_id       text NOT NULL,
  created_at         text NOT NULL,
  UNIQUE (id, case_id),
  FOREIGN KEY (evidence_id, case_id) REFERENCES evidence_items (id, case_id),
  FOREIGN KEY (run_id, case_id) REFERENCES analysis_runs (id, case_id),
  FOREIGN KEY (graph_run_id, case_id) REFERENCES graph_runs (id, case_id),
  CHECK ((source_kind = 'observation' AND run_id IS NOT NULL) OR (source_kind = 'evidence_record' AND run_id IS NULL))
);
CREATE INDEX artifacts_case ON artifacts (case_id, type);
CREATE INDEX artifacts_evidence ON artifacts (evidence_id);
CREATE INDEX artifacts_fingerprint ON artifacts (case_id, fingerprint);

CREATE TABLE artifact_sources (
  artifact_id    text NOT NULL,
  observation_id text NOT NULL,
  case_id        text NOT NULL,
  PRIMARY KEY (artifact_id, observation_id),
  FOREIGN KEY (artifact_id, case_id) REFERENCES artifacts (id, case_id),
  FOREIGN KEY (observation_id, case_id) REFERENCES observations (id, case_id)
);

CREATE TABLE entities (
  id           text PRIMARY KEY,
  case_id      text NOT NULL REFERENCES cases(id),
  type         text NOT NULL CHECK (length(type) > 0),
  key          text NOT NULL CHECK (length(key) > 0),
  key_json     text NOT NULL,
  graph_run_id text NOT NULL,
  created_at   text NOT NULL,
  UNIQUE (id, case_id),
  UNIQUE (case_id, type, key),
  FOREIGN KEY (graph_run_id, case_id) REFERENCES graph_runs (id, case_id)
);

CREATE TABLE entity_artifacts (
  entity_id    text NOT NULL,
  artifact_id  text NOT NULL,
  case_id      text NOT NULL,
  rule_id      text NOT NULL CHECK (length(rule_id) > 0),
  rule_version text NOT NULL,
  basis        text NOT NULL,
  graph_run_id text NOT NULL,
  PRIMARY KEY (entity_id, artifact_id, rule_id),
  FOREIGN KEY (entity_id, case_id) REFERENCES entities (id, case_id),
  FOREIGN KEY (artifact_id, case_id) REFERENCES artifacts (id, case_id),
  FOREIGN KEY (graph_run_id, case_id) REFERENCES graph_runs (id, case_id)
);
CREATE INDEX entity_artifacts_artifact ON entity_artifacts (artifact_id);

CREATE TABLE relationships (
  id               text PRIMARY KEY,
  case_id          text NOT NULL REFERENCES cases(id),
  graph_run_id     text NOT NULL,
  rule_id          text NOT NULL CHECK (length(rule_id) > 0),
  rule_version     text NOT NULL,
  rel_type         text NOT NULL CHECK (length(rel_type) > 0),
  src_entity_id    text NOT NULL,
  dst_entity_id    text NOT NULL,
  assurance        text NOT NULL CHECK (assurance IN ('exact_identity', 'bounded_inference', 'conflict')),
  explanation_json text NOT NULL,
  created_at       text NOT NULL,
  UNIQUE (id, case_id),
  FOREIGN KEY (src_entity_id, case_id) REFERENCES entities (id, case_id),
  FOREIGN KEY (dst_entity_id, case_id) REFERENCES entities (id, case_id),
  FOREIGN KEY (graph_run_id, case_id) REFERENCES graph_runs (id, case_id),
  CHECK (src_entity_id <> dst_entity_id OR rel_type = 'conflicting_timestamps'),
  CHECK ((assurance = 'conflict') = (rel_type = 'conflicting_timestamps'))
);
CREATE INDEX relationships_case ON relationships (case_id, rel_type);
CREATE INDEX relationships_src ON relationships (src_entity_id);
CREATE INDEX relationships_dst ON relationships (dst_entity_id);

CREATE TABLE relationship_support (
  relationship_id text NOT NULL,
  artifact_id     text NOT NULL,
  case_id         text NOT NULL,
  PRIMARY KEY (relationship_id, artifact_id),
  FOREIGN KEY (relationship_id, case_id) REFERENCES relationships (id, case_id),
  FOREIGN KEY (artifact_id, case_id) REFERENCES artifacts (id, case_id)
);

-- A source observation must belong to the very run (and so evidence item) the artifact claims; an artifact's run must belong to its evidence.
CREATE FUNCTION argus_artifact_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.run_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM analysis_runs r WHERE r.id = NEW.run_id AND r.case_id = NEW.case_id AND r.evidence_id = NEW.evidence_id AND r.status = 'completed') THEN
    RAISE EXCEPTION 'artifact run must be a completed run of the artifact evidence item' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER artifacts_guard BEFORE INSERT ON artifacts FOR EACH ROW EXECUTE FUNCTION argus_artifact_guard();

CREATE FUNCTION argus_artifact_source_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM artifacts a JOIN observations o ON o.id = NEW.observation_id AND o.case_id = NEW.case_id
                 WHERE a.id = NEW.artifact_id AND a.case_id = NEW.case_id AND a.source_kind = 'observation'
                   AND o.run_id = a.run_id AND o.evidence_id = a.evidence_id) THEN
    RAISE EXCEPTION 'artifact source observation does not belong to the artifact run' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER artifact_sources_guard BEFORE INSERT ON artifact_sources FOR EACH ROW EXECUTE FUNCTION argus_artifact_source_guard();

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['graph_requests','graph_runs','artifacts','artifact_sources','entities','entity_artifacts','relationships',
                           'relationship_support'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation()',
                   t || '_no_truncate', t);
  END LOOP;
END $$;
