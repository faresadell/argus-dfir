-- 0014: legal hold, retention and disposal. Four APPEND-ONLY tables. A disposal is recorded (evidence_disposals, with the item's hash) in the
-- same transaction as its audit entries and BEFORE the application removes any byte from the object store. No updates, deletes or
-- truncates (trigger). Applied by scripts/pg_migrate.sh.

CREATE TABLE legal_holds (
  id         bigserial PRIMARY KEY,
  case_id    text NOT NULL REFERENCES cases(id),
  action     text NOT NULL CHECK (action IN ('place','release')),
  reason     text NOT NULL CHECK (length(btrim(reason)) > 0),
  matter_ref text NOT NULL DEFAULT '',
  actor      text NOT NULL CHECK (length(btrim(actor)) > 0),
  at         text NOT NULL
);
CREATE INDEX legal_holds_case ON legal_holds (case_id, id);

CREATE TABLE disposal_requests (
  id           text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  case_id      text NOT NULL REFERENCES cases(id),
  reason       text NOT NULL CHECK (length(btrim(reason)) > 0),
  basis_json   text NOT NULL CHECK (basis_json::jsonb IS NOT NULL),
  requested_by text NOT NULL CHECK (length(btrim(requested_by)) > 0),
  requested_at text NOT NULL
);
CREATE INDEX disposal_requests_case ON disposal_requests (case_id);

CREATE TABLE disposal_events (
  id          bigserial PRIMARY KEY,
  request_id  text NOT NULL REFERENCES disposal_requests(id),
  kind        text NOT NULL CHECK (kind IN ('approved','rejected','executed','bytes_removed')),
  note        text NOT NULL DEFAULT '',
  detail_json text NOT NULL CHECK (detail_json::jsonb IS NOT NULL),
  actor       text NOT NULL CHECK (length(btrim(actor)) > 0),
  at          text NOT NULL
);
CREATE INDEX disposal_events_request ON disposal_events (request_id, id);

CREATE TABLE evidence_disposals (
  evidence_id text PRIMARY KEY REFERENCES evidence_items(id),
  case_id     text NOT NULL REFERENCES cases(id),
  request_id  text NOT NULL REFERENCES disposal_requests(id),
  sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes  bigint NOT NULL CHECK (size_bytes >= 0),
  disposed_by text NOT NULL CHECK (length(btrim(disposed_by)) > 0),
  disposed_at text NOT NULL
);
CREATE INDEX evidence_disposals_case ON evidence_disposals (case_id);

CREATE FUNCTION argus_retention_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER legal_holds_append_only BEFORE UPDATE OR DELETE ON legal_holds FOR EACH ROW EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER legal_holds_no_truncate BEFORE TRUNCATE ON legal_holds FOR EACH STATEMENT EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER disposal_requests_append_only BEFORE UPDATE OR DELETE ON disposal_requests FOR EACH ROW EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER disposal_requests_no_truncate BEFORE TRUNCATE ON disposal_requests FOR EACH STATEMENT EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER disposal_events_append_only BEFORE UPDATE OR DELETE ON disposal_events FOR EACH ROW EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER disposal_events_no_truncate BEFORE TRUNCATE ON disposal_events FOR EACH STATEMENT EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER evidence_disposals_append_only BEFORE UPDATE OR DELETE ON evidence_disposals FOR EACH ROW EXECUTE FUNCTION argus_retention_append_only();
CREATE TRIGGER evidence_disposals_no_truncate BEFORE TRUNCATE ON evidence_disposals FOR EACH STATEMENT EXECUTE FUNCTION argus_retention_append_only();
