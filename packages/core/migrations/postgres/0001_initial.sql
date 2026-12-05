-- ARGUS DFIR schema, migration 0001.
-- Applied inside a single transaction by scripts/pg_migrate.sh. Do not add BEGIN/COMMIT here.
-- Never edit this file after it has been applied anywhere: the runner stores its sha256 and refuses to
-- continue if it changes. Add 0002_*.sql instead.
--
-- Timestamps and JSON documents are stored as TEXT on purpose: the custody and audit hash chains commit
-- to the exact strings the application wrote, and timestamptz/jsonb would re-format them.

CREATE TABLE cases (
  id          text PRIMARY KEY
              CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  name        text NOT NULL CHECK (length(btrim(name)) > 0),
  description text NOT NULL,
  created_by  text NOT NULL CHECK (length(btrim(created_by)) > 0),
  created_at  text NOT NULL
);

CREATE TABLE evidence_items (
  id                 text PRIMARY KEY
                     CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  case_id            text NOT NULL REFERENCES cases (id),
  parent_evidence_id text REFERENCES evidence_items (id),
  derivation_kind    text,
  derivation_job_id  text,
  derived_path       text,
  original_filename  text NOT NULL,
  storage_relpath    text NOT NULL UNIQUE,
  size_bytes         bigint NOT NULL CHECK (size_bytes >= 0),
  sha256             text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  sha1               text NOT NULL CHECK (sha1 ~ '^[0-9a-f]{40}$'),
  md5                text NOT NULL CHECK (md5 ~ '^[0-9a-f]{32}$'),
  source_description text NOT NULL,
  acquisition_json   text NOT NULL,
  uploaded_by        text NOT NULL CHECK (length(btrim(uploaded_by)) > 0),
  uploaded_at        text NOT NULL,
  state              text NOT NULL CHECK (state IN ('available', 'quarantined')),
  CHECK ((parent_evidence_id IS NULL AND derivation_kind IS NULL
          AND derivation_job_id IS NULL AND derived_path IS NULL)
      OR (parent_evidence_id IS NOT NULL AND derivation_kind IS NOT NULL
          AND derivation_job_id IS NOT NULL AND derived_path IS NOT NULL))
);
CREATE INDEX evidence_items_case_idx ON evidence_items (case_id);
CREATE INDEX evidence_items_parent_idx ON evidence_items (parent_evidence_id) WHERE parent_evidence_id IS NOT NULL;
CREATE INDEX evidence_items_sha256_idx ON evidence_items (sha256);

CREATE TABLE integrity_checks (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  evidence_id text NOT NULL REFERENCES evidence_items (id),
  algo        text NOT NULL,
  expected    text NOT NULL,
  computed    text,
  result      text NOT NULL CHECK (result IN ('match', 'mismatch', 'missing', 'error')),
  context     text NOT NULL CHECK (context IN ('pre_job', 'post_job', 'periodic', 'manual')),
  actor       text NOT NULL,
  at          text NOT NULL,
  detail      text NOT NULL
);
CREATE INDEX integrity_checks_evidence_idx ON integrity_checks (evidence_id, id);

CREATE TABLE custody_events (
  evidence_id  text NOT NULL REFERENCES evidence_items (id),
  seq          bigint NOT NULL CHECK (seq >= 1),
  at           text NOT NULL,
  actor        text NOT NULL,
  action       text NOT NULL,
  details_json text NOT NULL,
  prev_hash    text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  entry_hash   text NOT NULL CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
  PRIMARY KEY (evidence_id, seq)
);

CREATE TABLE audit_log (
  seq          bigint PRIMARY KEY CHECK (seq >= 1),
  at           text NOT NULL,
  actor        text NOT NULL,
  action       text NOT NULL,
  object_type  text NOT NULL,
  object_id    text NOT NULL,
  details_json text NOT NULL,
  prev_hash    text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  entry_hash   text NOT NULL CHECK (entry_hash ~ '^[0-9a-f]{64}$')
);
CREATE INDEX audit_log_object_idx ON audit_log (object_type, object_id);

-- ---------------------------------------------------------------------------------------------
-- Append-only protection. Row triggers stop UPDATE/DELETE; statement triggers stop TRUNCATE
-- (which bypasses row triggers). These hold even for the table owner and superusers, except that a
-- superuser/owner can still DISABLE the triggers: the application role must therefore never own
-- these tables (see deploy/postgres/grants.sql) and chain anchoring (docs/spec/EVIDENCE_INGEST.md)
-- remains the detector for a privileged rewrite.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION argus_reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only: % rejected', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER custody_events_append_only BEFORE UPDATE OR DELETE ON custody_events
  FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation();
CREATE TRIGGER custody_events_no_truncate BEFORE TRUNCATE ON custody_events
  FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation();

CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation();

CREATE TRIGGER integrity_checks_append_only BEFORE UPDATE OR DELETE ON integrity_checks
  FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation();
CREATE TRIGGER integrity_checks_no_truncate BEFORE TRUNCATE ON integrity_checks
  FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation();

CREATE TRIGGER evidence_items_no_delete BEFORE DELETE ON evidence_items
  FOR EACH ROW EXECUTE FUNCTION argus_reject_mutation();
CREATE TRIGGER evidence_items_no_truncate BEFORE TRUNCATE ON evidence_items
  FOR EACH STATEMENT EXECUTE FUNCTION argus_reject_mutation();

-- ---------------------------------------------------------------------------------------------
-- Evidence metadata is immutable; only available -> quarantined is a legal change, and
-- quarantine is sticky (no way back through SQL; release requires a reviewed, audited migration).
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION argus_evidence_update_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ROW(NEW.id, NEW.case_id, NEW.parent_evidence_id, NEW.derivation_kind, NEW.derivation_job_id,
         NEW.derived_path, NEW.original_filename, NEW.storage_relpath, NEW.size_bytes, NEW.sha256,
         NEW.sha1, NEW.md5, NEW.source_description, NEW.acquisition_json, NEW.uploaded_by, NEW.uploaded_at)
     IS DISTINCT FROM
     ROW(OLD.id, OLD.case_id, OLD.parent_evidence_id, OLD.derivation_kind, OLD.derivation_job_id,
         OLD.derived_path, OLD.original_filename, OLD.storage_relpath, OLD.size_bytes, OLD.sha256,
         OLD.sha1, OLD.md5, OLD.source_description, OLD.acquisition_json, OLD.uploaded_by, OLD.uploaded_at)
  THEN
    RAISE EXCEPTION 'evidence_items: immutable column change rejected'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.state = 'quarantined' AND NEW.state <> 'quarantined' THEN
    RAISE EXCEPTION 'evidence_items: quarantine is sticky'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER evidence_items_update_guard BEFORE UPDATE ON evidence_items
  FOR EACH ROW EXECUTE FUNCTION argus_evidence_update_guard();

-- ---------------------------------------------------------------------------------------------
-- Chain linkage: each new entry must continue exactly from the previous one (seq + 1, prev_hash =
-- previous entry_hash, genesis = 64 zeros). The database cannot recompute the application's canonical
-- hash, but it can refuse gaps, forks and reordering. Writers serialize with advisory locks (see
-- PostgresRepository); the primary key still rejects a duplicate seq if a writer forgets.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION argus_custody_link_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_seq bigint; last_hash text;
BEGIN
  SELECT seq, entry_hash INTO last_seq, last_hash FROM custody_events
   WHERE evidence_id = NEW.evidence_id ORDER BY seq DESC LIMIT 1;
  IF NOT FOUND THEN last_seq := 0; last_hash := repeat('0', 64); END IF;
  IF NEW.seq <> last_seq + 1 OR NEW.prev_hash <> last_hash THEN
    RAISE EXCEPTION 'custody chain linkage violation for evidence %', NEW.evidence_id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER custody_events_link_guard BEFORE INSERT ON custody_events
  FOR EACH ROW EXECUTE FUNCTION argus_custody_link_guard();

CREATE FUNCTION argus_audit_link_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_seq bigint; last_hash text;
BEGIN
  SELECT seq, entry_hash INTO last_seq, last_hash FROM audit_log ORDER BY seq DESC LIMIT 1;
  IF NOT FOUND THEN last_seq := 0; last_hash := repeat('0', 64); END IF;
  IF NEW.seq <> last_seq + 1 OR NEW.prev_hash <> last_hash THEN
    RAISE EXCEPTION 'audit chain linkage violation'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER audit_log_link_guard BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION argus_audit_link_guard();
