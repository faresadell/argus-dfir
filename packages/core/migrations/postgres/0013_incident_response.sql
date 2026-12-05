-- 0013: incident response. Four APPEND-ONLY tables; current state is derived from the events by the application, which mirrors
-- every write into audit_log in the same transaction. No updates, deletes or truncates (trigger). Applied by scripts/pg_migrate.sh.

CREATE TABLE incidents (
  id          text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  case_id     text NOT NULL REFERENCES cases(id),
  title       text NOT NULL CHECK (length(btrim(title)) > 0),
  category    text NOT NULL CHECK (category IN ('ransomware','account_compromise','malware','phishing','data_exfiltration','network_intrusion','insider','dos','hunt','other')),
  summary     text NOT NULL DEFAULT '',
  severity    text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  priority    text NOT NULL CHECK (priority IN ('p1','p2','p3','p4')),
  detected_at text,
  created_by  text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at  text NOT NULL
);
CREATE INDEX incidents_case ON incidents (case_id);

CREATE TABLE incident_events (
  id           bigserial PRIMARY KEY,
  incident_id  text NOT NULL REFERENCES incidents(id),
  kind         text NOT NULL CHECK (kind IN ('update','playbook','lesson','followup')),
  payload_json text NOT NULL CHECK (payload_json::jsonb IS NOT NULL),
  actor        text NOT NULL CHECK (length(btrim(actor)) > 0),
  at           text NOT NULL
);
CREATE INDEX incident_events_incident ON incident_events (incident_id, id);

CREATE TABLE incident_tasks (
  id                text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  incident_id       text NOT NULL REFERENCES incidents(id),
  playbook_id       text,
  step_id           text,
  title             text NOT NULL CHECK (length(btrim(title)) > 0),
  phase             text NOT NULL CHECK (phase IN ('triage','investigate','contain','eradicate','recover','post_incident')),
  kind              text NOT NULL CHECK (kind IN ('collect','investigate','hunt','contain','eradicate','recover','review')),
  action            text,
  requires_approval integer NOT NULL CHECK (requires_approval IN (0,1)),
  guidance          text NOT NULL DEFAULT '',
  success           text NOT NULL DEFAULT '',
  created_by        text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at        text NOT NULL
);
CREATE INDEX incident_tasks_incident ON incident_tasks (incident_id);

CREATE TABLE incident_task_events (
  id           bigserial PRIMARY KEY,
  task_id      text NOT NULL REFERENCES incident_tasks(id),
  kind         text NOT NULL CHECK (kind IN ('status','note','link','approval_requested','approved','rejected','executed','verified')),
  payload_json text NOT NULL CHECK (payload_json::jsonb IS NOT NULL),
  actor        text NOT NULL CHECK (length(btrim(actor)) > 0),
  at           text NOT NULL
);
CREATE INDEX incident_task_events_task ON incident_task_events (task_id, id);

CREATE FUNCTION argus_incident_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER incidents_append_only BEFORE UPDATE OR DELETE ON incidents FOR EACH ROW EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incidents_no_truncate BEFORE TRUNCATE ON incidents FOR EACH STATEMENT EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_events_append_only BEFORE UPDATE OR DELETE ON incident_events FOR EACH ROW EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_events_no_truncate BEFORE TRUNCATE ON incident_events FOR EACH STATEMENT EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_tasks_append_only BEFORE UPDATE OR DELETE ON incident_tasks FOR EACH ROW EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_tasks_no_truncate BEFORE TRUNCATE ON incident_tasks FOR EACH STATEMENT EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_task_events_append_only BEFORE UPDATE OR DELETE ON incident_task_events FOR EACH ROW EXECUTE FUNCTION argus_incident_append_only();
CREATE TRIGGER incident_task_events_no_truncate BEFORE TRUNCATE ON incident_task_events FOR EACH STATEMENT EXECUTE FUNCTION argus_incident_append_only();
