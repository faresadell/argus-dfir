-- 0010 (Phase 23): agent & tool engine. Requests, tasks and per-task event chains.
--
--  * engine_tasks.state moves only along the table in argus_core/engine/contracts.py (TASK_TRANSITIONS); a trigger refuses any other move
--    and refuses every change to a terminal task. tests/unit/test_engine_repository.py fails if this file and the Python table drift apart.
--  * The task definition (node, capability, spec, limits) is immutable after creation; only state, attempt, agent, result, error and
--    timestamps change. Requests: only status, result, finished_at, cancel_requested and the lease change; terminal requests are frozen.
--  * engine_task_events is append-only (a per-task hash chain; the application also mirrors each event into audit_log in the same transaction).
--  * No deletes anywhere.
-- Applied inside one transaction by scripts/pg_migrate.sh.

CREATE TABLE engine_requests (
  id               text PRIMARY KEY,
  case_id          text NOT NULL REFERENCES cases(id),
  requested_by     text NOT NULL CHECK (length(requested_by) > 0),
  requested_at     text NOT NULL,
  status           text NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
  params_json      text NOT NULL,
  result_json      text,
  finished_at      text,
  cancel_requested integer NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0,1)),
  lease_owner      text,
  lease_expires_at text,
  UNIQUE (id, case_id)
);
CREATE INDEX engine_requests_case ON engine_requests (case_id, requested_at);

CREATE TABLE engine_tasks (
  id            text PRIMARY KEY,
  request_id    text NOT NULL,
  case_id       text NOT NULL,
  node          text NOT NULL,
  capability    text NOT NULL,
  spec_json     text NOT NULL,
  state         text NOT NULL CHECK (state IN ('queued','validated','assigned','running','completed','failed','cancelled','timed_out')),
  attempt       integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  max_attempts  integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 3),
  timeout_s     double precision NOT NULL CHECK (timeout_s > 0 AND timeout_s <= 900),
  agent_id      text,
  result_json   text,
  error_code    text,
  error_message text,
  created_at    text NOT NULL,
  updated_at    text NOT NULL,
  started_at    text,
  finished_at   text,
  UNIQUE (request_id, node),
  UNIQUE (id, case_id),
  FOREIGN KEY (request_id, case_id) REFERENCES engine_requests (id, case_id)
);
CREATE INDEX engine_tasks_request ON engine_tasks (request_id);

CREATE TABLE engine_task_events (
  task_id      text NOT NULL REFERENCES engine_tasks(id),
  seq          integer NOT NULL CHECK (seq >= 1),
  at           text NOT NULL,
  actor        text NOT NULL,
  event        text NOT NULL,
  details_json text NOT NULL,
  prev_hash    text NOT NULL CHECK (length(prev_hash) = 64),
  entry_hash   text NOT NULL CHECK (length(entry_hash) = 64),
  PRIMARY KEY (task_id, seq)
);

CREATE FUNCTION argus_engine_task_guard() RETURNS trigger AS $$
BEGIN
  IF OLD.state IN ('cancelled','completed','failed','timed_out') THEN
    RAISE EXCEPTION 'engine task is terminal' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.id <> OLD.id OR NEW.request_id <> OLD.request_id OR NEW.case_id <> OLD.case_id OR NEW.node <> OLD.node
     OR NEW.capability <> OLD.capability OR NEW.spec_json <> OLD.spec_json OR NEW.created_at <> OLD.created_at
     OR NEW.max_attempts <> OLD.max_attempts OR NEW.timeout_s <> OLD.timeout_s THEN
    RAISE EXCEPTION 'engine task definition is immutable' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state <> OLD.state AND NOT (
    (OLD.state = 'assigned' AND NEW.state IN ('cancelled', 'failed', 'queued', 'running')) OR
    (OLD.state = 'queued' AND NEW.state IN ('cancelled', 'failed', 'validated')) OR
    (OLD.state = 'running' AND NEW.state IN ('cancelled', 'completed', 'failed', 'queued', 'timed_out')) OR
    (OLD.state = 'validated' AND NEW.state IN ('assigned', 'cancelled', 'failed', 'queued'))
  ) THEN
    RAISE EXCEPTION 'illegal engine task transition' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER engine_tasks_guard BEFORE UPDATE ON engine_tasks FOR EACH ROW EXECUTE FUNCTION argus_engine_task_guard();

CREATE FUNCTION argus_engine_request_guard() RETURNS trigger AS $$
BEGIN
  IF OLD.status IN ('completed','failed','cancelled') THEN
    RAISE EXCEPTION 'engine request is terminal' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.id <> OLD.id OR NEW.case_id <> OLD.case_id OR NEW.requested_by <> OLD.requested_by OR NEW.requested_at <> OLD.requested_at
     OR NEW.params_json <> OLD.params_json THEN
    RAISE EXCEPTION 'engine request definition is immutable' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER engine_requests_guard BEFORE UPDATE ON engine_requests FOR EACH ROW EXECUTE FUNCTION argus_engine_request_guard();

CREATE FUNCTION argus_engine_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER engine_task_events_append_only BEFORE UPDATE OR DELETE ON engine_task_events FOR EACH ROW EXECUTE FUNCTION argus_engine_append_only();
CREATE TRIGGER engine_tasks_no_delete BEFORE DELETE ON engine_tasks FOR EACH ROW EXECUTE FUNCTION argus_engine_append_only();
CREATE TRIGGER engine_requests_no_delete BEFORE DELETE ON engine_requests FOR EACH ROW EXECUTE FUNCTION argus_engine_append_only();
