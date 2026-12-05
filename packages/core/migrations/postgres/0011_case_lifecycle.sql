-- 0011: case lifecycle. Status and detail changes of a case are APPEND-ONLY events; the `cases` row itself never changes.
--  * The current status/name/description of a case = the latest non-NULL values in case_events over the original cases row.
--  * Each event is mirrored into audit_log (action `case_updated`) by the application in the same transaction.
--  * No updates, no deletes (trigger). Applied inside one transaction by scripts/pg_migrate.sh.

CREATE TABLE case_events (
  id          bigserial PRIMARY KEY,
  case_id     text NOT NULL REFERENCES cases(id),
  status      text CHECK (status IS NULL OR status IN ('open','in_progress','on_hold','closed')),
  name        text CHECK (name IS NULL OR length(btrim(name)) > 0),
  description text,
  note        text NOT NULL DEFAULT '',
  actor       text NOT NULL CHECK (length(btrim(actor)) > 0),
  at          text NOT NULL,
  CHECK (status IS NOT NULL OR name IS NOT NULL OR description IS NOT NULL)
);
CREATE INDEX case_events_case ON case_events (case_id, id);

CREATE FUNCTION argus_case_events_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'case_events is append-only' USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER case_events_append_only BEFORE UPDATE OR DELETE ON case_events FOR EACH ROW EXECUTE FUNCTION argus_case_events_append_only();
CREATE TRIGGER case_events_no_truncate BEFORE TRUNCATE ON case_events FOR EACH STATEMENT EXECUTE FUNCTION argus_case_events_append_only();
