-- 0015: threat hunting. Four APPEND-ONLY tables: imported IOC sets (with the SHA-256 of the source text), hunt definitions, hunt events
-- (notes, conclusions, escalations) and hunt runs (each execution with its full result). No updates, deletes or truncates (trigger).
-- Applied by scripts/pg_migrate.sh.

CREATE TABLE ioc_sets (
  id               text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  case_id          text NOT NULL REFERENCES cases(id),
  name             text NOT NULL CHECK (length(btrim(name)) > 0),
  format           text NOT NULL CHECK (format IN ('csv','stix','misp')),
  source_sha256    text NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
  iocs_json        text NOT NULL CHECK (iocs_json::jsonb IS NOT NULL),
  unsupported_json text NOT NULL CHECK (unsupported_json::jsonb IS NOT NULL),
  created_by       text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at       text NOT NULL
);
CREATE INDEX ioc_sets_case ON ioc_sets (case_id);

CREATE TABLE hunts (
  id              text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  case_id         text NOT NULL REFERENCES cases(id),
  title           text NOT NULL CHECK (length(btrim(title)) > 0),
  kind            text NOT NULL CHECK (kind IN ('library','query','ioc')),
  hypothesis      text NOT NULL DEFAULT '',
  definition_json text NOT NULL CHECK (definition_json::jsonb IS NOT NULL),
  attack_json     text NOT NULL CHECK (attack_json::jsonb IS NOT NULL),
  created_by      text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at      text NOT NULL
);
CREATE INDEX hunts_case ON hunts (case_id);

CREATE TABLE hunt_events (
  id           bigserial PRIMARY KEY,
  hunt_id      text NOT NULL REFERENCES hunts(id),
  kind         text NOT NULL CHECK (kind IN ('note','concluded','reopened','escalated')),
  payload_json text NOT NULL CHECK (payload_json::jsonb IS NOT NULL),
  actor        text NOT NULL CHECK (length(btrim(actor)) > 0),
  at           text NOT NULL
);
CREATE INDEX hunt_events_hunt ON hunt_events (hunt_id, id);

CREATE TABLE hunt_runs (
  id          text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  hunt_id     text NOT NULL REFERENCES hunts(id),
  case_id     text NOT NULL REFERENCES cases(id),
  status      text NOT NULL CHECK (status IN ('matches','no_matches','no_data')),
  match_count integer NOT NULL CHECK (match_count >= 0),
  examined    integer NOT NULL CHECK (examined >= 0),
  result_json text NOT NULL CHECK (result_json::jsonb IS NOT NULL),
  actor       text NOT NULL CHECK (length(btrim(actor)) > 0),
  at          text NOT NULL
);
CREATE INDEX hunt_runs_hunt ON hunt_runs (hunt_id, at);

CREATE FUNCTION argus_hunt_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER ioc_sets_append_only BEFORE UPDATE OR DELETE ON ioc_sets FOR EACH ROW EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER ioc_sets_no_truncate BEFORE TRUNCATE ON ioc_sets FOR EACH STATEMENT EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunts_append_only BEFORE UPDATE OR DELETE ON hunts FOR EACH ROW EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunts_no_truncate BEFORE TRUNCATE ON hunts FOR EACH STATEMENT EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunt_events_append_only BEFORE UPDATE OR DELETE ON hunt_events FOR EACH ROW EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunt_events_no_truncate BEFORE TRUNCATE ON hunt_events FOR EACH STATEMENT EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunt_runs_append_only BEFORE UPDATE OR DELETE ON hunt_runs FOR EACH ROW EXECUTE FUNCTION argus_hunt_append_only();
CREATE TRIGGER hunt_runs_no_truncate BEFORE TRUNCATE ON hunt_runs FOR EACH STATEMENT EXECUTE FUNCTION argus_hunt_append_only();
