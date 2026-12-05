"""SQLite repository: DEVELOPMENT AND TESTS ONLY.

The production backend is PostgreSQL (ADR 0002, docs/spec/POSTGRES.md). SQLite is kept so the
test suite runs anywhere with no services. Integrity rules (append-only tables, immutable evidence
columns, sticky quarantine, lineage all-or-nothing) are enforced by triggers/constraints below,
mirroring packages/core/migrations/postgres/0001_initial.sql.
"""
from __future__ import annotations

import sqlite3

from .repository_api import Appended  # noqa: F401  (re-exported for existing importers)
from .repository_sql import SqlRepositoryBase, audit_payload, custody_payload  # noqa: F401

_RAW_OUTPUTS_DDL = """CREATE TABLE IF NOT EXISTS run_raw_outputs(
  run_id TEXT NOT NULL REFERENCES analysis_runs(id), stream TEXT NOT NULL CHECK(stream IN ('stdout','stderr','stdout_crosscheck')),
  relpath TEXT NOT NULL CHECK(relpath NOT LIKE '/%' AND relpath NOT LIKE '%..%'),
  size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), sha256 TEXT NOT NULL CHECK(length(sha256)=64),
  truncated INTEGER NOT NULL CHECK(truncated IN (0,1)), PRIMARY KEY(run_id, stream))"""

from .repository_engine import ENGINE_DDL  # noqa: E402
from .repository_case import CASE_DDL  # noqa: E402
from .repository_license import LICENSE_DDL  # noqa: E402
from .repository_incident import INCIDENT_DDL  # noqa: E402
from .repository_retention import RETENTION_DDL  # noqa: E402
from .repository_hunt import HUNT_DDL  # noqa: E402
from .repository_fleet import FLEET_DDL  # noqa: E402
from .repository_identity import IDENTITY_DDL  # noqa: E402

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, name TEXT NOT NULL CHECK(length(name)>0), description TEXT NOT NULL,
  created_by TEXT NOT NULL CHECK(length(created_by)>0), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS evidence_items(
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  parent_evidence_id TEXT REFERENCES evidence_items(id),
  derivation_kind TEXT, derivation_job_id TEXT, derived_path TEXT,
  original_filename TEXT NOT NULL, storage_relpath TEXT NOT NULL UNIQUE,
  size_bytes INTEGER NOT NULL CHECK(size_bytes>=0),
  sha256 TEXT NOT NULL CHECK(length(sha256)=64), sha1 TEXT NOT NULL, md5 TEXT NOT NULL,
  source_description TEXT NOT NULL, acquisition_json TEXT NOT NULL,
  uploaded_by TEXT NOT NULL CHECK(length(uploaded_by)>0), uploaded_at TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('available','quarantined')),
  CHECK((parent_evidence_id IS NULL AND derivation_kind IS NULL AND derivation_job_id IS NULL AND derived_path IS NULL)
     OR (parent_evidence_id IS NOT NULL AND derivation_kind IS NOT NULL AND derivation_job_id IS NOT NULL AND derived_path IS NOT NULL)));

CREATE TABLE IF NOT EXISTS integrity_checks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
  algo TEXT NOT NULL, expected TEXT NOT NULL, computed TEXT,
  result TEXT NOT NULL CHECK(result IN ('match','mismatch','missing','error')),
  context TEXT NOT NULL CHECK(context IN ('pre_job','post_job','periodic','manual')),
  actor TEXT NOT NULL, at TEXT NOT NULL, detail TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS custody_events(
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
  seq INTEGER NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  details_json TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
  PRIMARY KEY(evidence_id, seq));

CREATE TABLE IF NOT EXISTS audit_log(
  seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  object_type TEXT NOT NULL, object_id TEXT NOT NULL, details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);

CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody_events
  BEGIN SELECT RAISE(ABORT,'custody_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody_events
  BEGIN SELECT RAISE(ABORT,'custody_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS checks_no_update BEFORE UPDATE ON integrity_checks
  BEGIN SELECT RAISE(ABORT,'integrity_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS checks_no_delete BEFORE DELETE ON integrity_checks
  BEGIN SELECT RAISE(ABORT,'integrity_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence_items
  BEGIN SELECT RAISE(ABORT,'evidence_items rows cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS evidence_immutable BEFORE UPDATE ON evidence_items
  WHEN OLD.id IS NOT NEW.id OR OLD.case_id IS NOT NEW.case_id
    OR OLD.parent_evidence_id IS NOT NEW.parent_evidence_id OR OLD.derivation_kind IS NOT NEW.derivation_kind
    OR OLD.derivation_job_id IS NOT NEW.derivation_job_id OR OLD.derived_path IS NOT NEW.derived_path
    OR OLD.original_filename IS NOT NEW.original_filename OR OLD.storage_relpath IS NOT NEW.storage_relpath
    OR OLD.size_bytes IS NOT NEW.size_bytes OR OLD.sha256 IS NOT NEW.sha256 OR OLD.sha1 IS NOT NEW.sha1
    OR OLD.md5 IS NOT NEW.md5 OR OLD.source_description IS NOT NEW.source_description
    OR OLD.acquisition_json IS NOT NEW.acquisition_json OR OLD.uploaded_by IS NOT NEW.uploaded_by
    OR OLD.uploaded_at IS NOT NEW.uploaded_at
    OR (OLD.state='quarantined' AND NEW.state<>'quarantined')
  BEGIN SELECT RAISE(ABORT,'evidence_items: immutable column or illegal state change'); END;

CREATE TABLE IF NOT EXISTS case_access_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL REFERENCES cases(id),
  subject TEXT NOT NULL CHECK(length(subject)>0), action TEXT NOT NULL CHECK(action IN ('grant','revoke')),
  by_actor TEXT NOT NULL CHECK(length(by_actor)>0), at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS case_access_events_lookup ON case_access_events(case_id, subject, id);

CREATE TABLE IF NOT EXISTS analysis_runs(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
  tool TEXT NOT NULL CHECK(length(tool)>0), tool_version TEXT NOT NULL, tool_path TEXT NOT NULL, adapter_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('completed','failed','timeout','output_limit','killed','invalid_integrity')),
  requested_by TEXT NOT NULL CHECK(length(requested_by)>0), started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
  evidence_sha256_before TEXT NOT NULL CHECK(length(evidence_sha256_before)=64),
  evidence_sha256_after TEXT NOT NULL CHECK(length(evidence_sha256_after)=64),
  command_json TEXT NOT NULL, exit_code INTEGER, detected_type_json TEXT NOT NULL, limits_json TEXT NOT NULL,
  stderr_excerpt TEXT NOT NULL, error TEXT NOT NULL, raw_output_sha256 TEXT,
  observation_count INTEGER NOT NULL CHECK(observation_count>=0), truncated INTEGER NOT NULL CHECK(truncated IN (0,1)));
CREATE INDEX IF NOT EXISTS analysis_runs_evidence ON analysis_runs(evidence_id);

CREATE TABLE IF NOT EXISTS observations(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES analysis_runs(id), case_id TEXT NOT NULL REFERENCES cases(id),
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id), kind TEXT NOT NULL CHECK(length(kind)>0),
  key TEXT NOT NULL CHECK(length(key)>0), value TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS observations_run ON observations(run_id);

CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), title TEXT NOT NULL CHECK(length(title)>0),
  description TEXT NOT NULL, classification TEXT NOT NULL CHECK(classification IN ('observation','hypothesis')),
  author TEXT NOT NULL CHECK(length(author)>0), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS finding_observations(
  finding_id TEXT NOT NULL REFERENCES findings(id), observation_id TEXT NOT NULL REFERENCES observations(id),
  PRIMARY KEY(finding_id, observation_id));

CREATE TABLE IF NOT EXISTS finding_reviews(
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL REFERENCES findings(id),
  reviewer TEXT NOT NULL CHECK(length(reviewer)>0), decision TEXT NOT NULL CHECK(decision IN ('confirmed','rejected')),
  comment TEXT NOT NULL, at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS reports(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), generated_by TEXT NOT NULL CHECK(length(generated_by)>0),
  generated_at TEXT NOT NULL, content_json TEXT NOT NULL, content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64));

CREATE TRIGGER IF NOT EXISTS case_access_events_no_update BEFORE UPDATE ON case_access_events
  BEGIN SELECT RAISE(ABORT,'case_access_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS case_access_events_no_delete BEFORE DELETE ON case_access_events
  BEGIN SELECT RAISE(ABORT,'case_access_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_runs_no_update BEFORE UPDATE ON analysis_runs
  BEGIN SELECT RAISE(ABORT,'analysis_runs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_runs_no_delete BEFORE DELETE ON analysis_runs
  BEGIN SELECT RAISE(ABORT,'analysis_runs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS observations_no_update BEFORE UPDATE ON observations
  BEGIN SELECT RAISE(ABORT,'observations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS observations_no_delete BEFORE DELETE ON observations
  BEGIN SELECT RAISE(ABORT,'observations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS findings_no_update BEFORE UPDATE ON findings
  BEGIN SELECT RAISE(ABORT,'findings is append-only'); END;
CREATE TRIGGER IF NOT EXISTS findings_no_delete BEFORE DELETE ON findings
  BEGIN SELECT RAISE(ABORT,'findings is append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_observations_no_update BEFORE UPDATE ON finding_observations
  BEGIN SELECT RAISE(ABORT,'finding_observations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_observations_no_delete BEFORE DELETE ON finding_observations
  BEGIN SELECT RAISE(ABORT,'finding_observations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_reviews_no_update BEFORE UPDATE ON finding_reviews
  BEGIN SELECT RAISE(ABORT,'finding_reviews is append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_reviews_no_delete BEFORE DELETE ON finding_reviews
  BEGIN SELECT RAISE(ABORT,'finding_reviews is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reports_no_update BEFORE UPDATE ON reports
  BEGIN SELECT RAISE(ABORT,'reports is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reports_no_delete BEFORE DELETE ON reports
  BEGIN SELECT RAISE(ABORT,'reports is append-only'); END;

CREATE TABLE IF NOT EXISTS auth_users(
  subject_id TEXT PRIMARY KEY CHECK(length(subject_id) BETWEEN 1 AND 128),
  username TEXT NOT NULL CHECK(length(username) BETWEEN 3 AND 64),
  username_norm TEXT NOT NULL UNIQUE CHECK(length(username_norm) BETWEEN 3 AND 64),
  created_at TEXT NOT NULL, created_by TEXT NOT NULL CHECK(length(created_by)>0));

CREATE TABLE IF NOT EXISTS auth_user_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, subject_id TEXT NOT NULL REFERENCES auth_users(subject_id),
  action TEXT NOT NULL CHECK(action IN ('set_password','set_roles','disable','enable','revoke_sessions')),
  password_hash TEXT, roles_json TEXT, at TEXT NOT NULL, by_actor TEXT NOT NULL CHECK(length(by_actor)>0),
  CHECK(action<>'set_password' OR password_hash IS NOT NULL), CHECK(action<>'set_roles' OR roles_json IS NOT NULL));
CREATE INDEX IF NOT EXISTS auth_user_events_subject ON auth_user_events(subject_id, id);

CREATE TABLE IF NOT EXISTS auth_sessions(
  token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64), subject_id TEXT NOT NULL REFERENCES auth_users(subject_id),
  issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, event_watermark INTEGER NOT NULL CHECK(event_watermark>=0));

CREATE TABLE IF NOT EXISTS auth_session_revocations(
  token_hash TEXT PRIMARY KEY REFERENCES auth_sessions(token_hash), at TEXT NOT NULL,
  reason TEXT NOT NULL CHECK(length(reason)>0));

CREATE TABLE IF NOT EXISTS auth_login_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username_norm TEXT NOT NULL CHECK(length(username_norm) BETWEEN 1 AND 64),
  subject_id TEXT, success INTEGER NOT NULL CHECK(success IN (0,1)), at TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS auth_login_attempts_user ON auth_login_attempts(username_norm, id);

CREATE TRIGGER IF NOT EXISTS auth_users_no_update BEFORE UPDATE ON auth_users
  BEGIN SELECT RAISE(ABORT,'auth_users is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_users_no_delete BEFORE DELETE ON auth_users
  BEGIN SELECT RAISE(ABORT,'auth_users is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_user_events_no_update BEFORE UPDATE ON auth_user_events
  BEGIN SELECT RAISE(ABORT,'auth_user_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_user_events_no_delete BEFORE DELETE ON auth_user_events
  BEGIN SELECT RAISE(ABORT,'auth_user_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_sessions_no_update BEFORE UPDATE ON auth_sessions
  BEGIN SELECT RAISE(ABORT,'auth_sessions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_sessions_no_delete BEFORE DELETE ON auth_sessions
  BEGIN SELECT RAISE(ABORT,'auth_sessions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_session_revocations_no_update BEFORE UPDATE ON auth_session_revocations
  BEGIN SELECT RAISE(ABORT,'auth_session_revocations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_session_revocations_no_delete BEFORE DELETE ON auth_session_revocations
  BEGIN SELECT RAISE(ABORT,'auth_session_revocations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_login_attempts_no_update BEFORE UPDATE ON auth_login_attempts
  BEGIN SELECT RAISE(ABORT,'auth_login_attempts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_login_attempts_no_delete BEFORE DELETE ON auth_login_attempts
  BEGIN SELECT RAISE(ABORT,'auth_login_attempts is append-only'); END;


CREATE TABLE IF NOT EXISTS analysis_jobs(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 128), case_id TEXT NOT NULL REFERENCES cases(id),
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id), tool TEXT NOT NULL CHECK(length(tool) BETWEEN 1 AND 64),
  profile TEXT NOT NULL CHECK(length(profile) BETWEEN 1 AND 64), requested_by TEXT NOT NULL CHECK(length(requested_by)>0),
  created_at TEXT NOT NULL, max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 10));
CREATE INDEX IF NOT EXISTS analysis_jobs_evidence ON analysis_jobs(evidence_id);

CREATE TABLE IF NOT EXISTS analysis_job_inputs(
  job_id TEXT PRIMARY KEY REFERENCES analysis_jobs(id), case_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
  partition_artifact_id TEXT NOT NULL CHECK(length(partition_artifact_id) BETWEEN 1 AND 128));
CREATE TRIGGER IF NOT EXISTS analysis_job_inputs_no_update BEFORE UPDATE ON analysis_job_inputs
  BEGIN SELECT RAISE(ABORT,'analysis_job_inputs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_job_inputs_no_delete BEFORE DELETE ON analysis_job_inputs
  BEGIN SELECT RAISE(ABORT,'analysis_job_inputs is append-only'); END;

CREATE TABLE IF NOT EXISTS analysis_job_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL REFERENCES analysis_jobs(id),
  state TEXT NOT NULL CHECK(state IN ('queued','running','heartbeat','cancel_requested','cancelled','succeeded','failed')),
  at TEXT NOT NULL, actor TEXT NOT NULL CHECK(length(actor)>0), worker TEXT, attempt INTEGER NOT NULL CHECK(attempt>=0),
  lease_expires_at TEXT, available_at TEXT, run_id TEXT REFERENCES analysis_runs(id), detail_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS analysis_job_events_job ON analysis_job_events(job_id, id);

CREATE TABLE IF NOT EXISTS analysis_run_provenance(
  run_id TEXT PRIMARY KEY REFERENCES analysis_runs(id), job_id TEXT NOT NULL UNIQUE REFERENCES analysis_jobs(id),
  worker TEXT NOT NULL, attempt INTEGER NOT NULL CHECK(attempt>=1), backend TEXT NOT NULL, rootfs_sha256 TEXT NOT NULL,
  profile TEXT NOT NULL, isolation_json TEXT NOT NULL);

""" + _RAW_OUTPUTS_DDL + """;

CREATE TABLE IF NOT EXISTS worker_status_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, worker TEXT NOT NULL CHECK(length(worker) BETWEEN 1 AND 128),
  at TEXT NOT NULL, status_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS worker_status_events_worker ON worker_status_events(worker, id);

CREATE TRIGGER IF NOT EXISTS analysis_jobs_no_update BEFORE UPDATE ON analysis_jobs
  BEGIN SELECT RAISE(ABORT,'analysis_jobs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_jobs_no_delete BEFORE DELETE ON analysis_jobs
  BEGIN SELECT RAISE(ABORT,'analysis_jobs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_job_events_no_update BEFORE UPDATE ON analysis_job_events
  BEGIN SELECT RAISE(ABORT,'analysis_job_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_job_events_no_delete BEFORE DELETE ON analysis_job_events
  BEGIN SELECT RAISE(ABORT,'analysis_job_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_run_provenance_no_update BEFORE UPDATE ON analysis_run_provenance
  BEGIN SELECT RAISE(ABORT,'analysis_run_provenance is append-only'); END;
CREATE TRIGGER IF NOT EXISTS analysis_run_provenance_no_delete BEFORE DELETE ON analysis_run_provenance
  BEGIN SELECT RAISE(ABORT,'analysis_run_provenance is append-only'); END;
CREATE TRIGGER IF NOT EXISTS run_raw_outputs_no_update BEFORE UPDATE ON run_raw_outputs
  BEGIN SELECT RAISE(ABORT,'run_raw_outputs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS run_raw_outputs_no_delete BEFORE DELETE ON run_raw_outputs
  BEGIN SELECT RAISE(ABORT,'run_raw_outputs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS worker_status_events_no_update BEFORE UPDATE ON worker_status_events
  BEGIN SELECT RAISE(ABORT,'worker_status_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS worker_status_events_no_delete BEFORE DELETE ON worker_status_events
  BEGIN SELECT RAISE(ABORT,'worker_status_events is append-only'); END;

CREATE UNIQUE INDEX IF NOT EXISTS evidence_items_id_case_uniq ON evidence_items(id, case_id);
CREATE UNIQUE INDEX IF NOT EXISTS analysis_runs_id_case_uniq ON analysis_runs(id, case_id);
CREATE UNIQUE INDEX IF NOT EXISTS observations_id_case_uniq ON observations(id, case_id);

CREATE TABLE IF NOT EXISTS graph_requests(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), requested_by TEXT NOT NULL CHECK(length(requested_by)>0),
  requested_at TEXT NOT NULL, params_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS graph_runs(
  id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES graph_requests(id), case_id TEXT NOT NULL REFERENCES cases(id),
  worker TEXT NOT NULL CHECK(length(worker)>0), status TEXT NOT NULL CHECK(status IN ('succeeded','failed')),
  started_at TEXT NOT NULL, finished_at TEXT NOT NULL, params_json TEXT NOT NULL, input_digest TEXT NOT NULL CHECK(length(input_digest)=64),
  rule_versions_json TEXT NOT NULL, counts_json TEXT NOT NULL, notes_json TEXT NOT NULL, error TEXT NOT NULL,
  seq INTEGER NOT NULL DEFAULT 0,
  UNIQUE(id, case_id));
CREATE UNIQUE INDEX IF NOT EXISTS graph_runs_one_success ON graph_runs(request_id) WHERE status='succeeded';
CREATE TABLE IF NOT EXISTS artifacts(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), evidence_id TEXT NOT NULL, run_id TEXT,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('observation','evidence_record')), schema_version INTEGER NOT NULL CHECK(schema_version>=1),
  type TEXT NOT NULL CHECK(length(type)>0), attrs_json TEXT NOT NULL, time_json TEXT, raw_json TEXT NOT NULL,
  normalizer TEXT NOT NULL CHECK(length(normalizer)>0), normalizer_version TEXT NOT NULL, tool TEXT NOT NULL, tool_version TEXT NOT NULL,
  record_ref TEXT, fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64), graph_run_id TEXT NOT NULL, created_at TEXT NOT NULL,
  UNIQUE(id, case_id),
  FOREIGN KEY(evidence_id, case_id) REFERENCES evidence_items(id, case_id),
  FOREIGN KEY(run_id, case_id) REFERENCES analysis_runs(id, case_id),
  FOREIGN KEY(graph_run_id, case_id) REFERENCES graph_runs(id, case_id),
  CHECK((source_kind='observation' AND run_id IS NOT NULL) OR (source_kind='evidence_record' AND run_id IS NULL)));
CREATE INDEX IF NOT EXISTS artifacts_case ON artifacts(case_id, type);
CREATE TABLE IF NOT EXISTS artifact_sources(
  artifact_id TEXT NOT NULL, observation_id TEXT NOT NULL, case_id TEXT NOT NULL, PRIMARY KEY(artifact_id, observation_id),
  FOREIGN KEY(artifact_id, case_id) REFERENCES artifacts(id, case_id),
  FOREIGN KEY(observation_id, case_id) REFERENCES observations(id, case_id));
CREATE TABLE IF NOT EXISTS entities(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), type TEXT NOT NULL CHECK(length(type)>0), key TEXT NOT NULL CHECK(length(key)>0),
  key_json TEXT NOT NULL, graph_run_id TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(id, case_id), UNIQUE(case_id, type, key),
  FOREIGN KEY(graph_run_id, case_id) REFERENCES graph_runs(id, case_id));
CREATE TABLE IF NOT EXISTS entity_artifacts(
  entity_id TEXT NOT NULL, artifact_id TEXT NOT NULL, case_id TEXT NOT NULL, rule_id TEXT NOT NULL CHECK(length(rule_id)>0),
  rule_version TEXT NOT NULL, basis TEXT NOT NULL, graph_run_id TEXT NOT NULL, PRIMARY KEY(entity_id, artifact_id, rule_id),
  FOREIGN KEY(entity_id, case_id) REFERENCES entities(id, case_id), FOREIGN KEY(artifact_id, case_id) REFERENCES artifacts(id, case_id),
  FOREIGN KEY(graph_run_id, case_id) REFERENCES graph_runs(id, case_id));
CREATE TABLE IF NOT EXISTS relationships(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), graph_run_id TEXT NOT NULL, rule_id TEXT NOT NULL CHECK(length(rule_id)>0),
  rule_version TEXT NOT NULL, rel_type TEXT NOT NULL CHECK(length(rel_type)>0), src_entity_id TEXT NOT NULL, dst_entity_id TEXT NOT NULL,
  assurance TEXT NOT NULL CHECK(assurance IN ('exact_identity','bounded_inference','conflict')), explanation_json TEXT NOT NULL,
  created_at TEXT NOT NULL, UNIQUE(id, case_id),
  FOREIGN KEY(src_entity_id, case_id) REFERENCES entities(id, case_id), FOREIGN KEY(dst_entity_id, case_id) REFERENCES entities(id, case_id),
  FOREIGN KEY(graph_run_id, case_id) REFERENCES graph_runs(id, case_id),
  CHECK(src_entity_id<>dst_entity_id OR rel_type='conflicting_timestamps'), CHECK((assurance='conflict')=(rel_type='conflicting_timestamps')));
CREATE TABLE IF NOT EXISTS relationship_support(
  relationship_id TEXT NOT NULL, artifact_id TEXT NOT NULL, case_id TEXT NOT NULL, PRIMARY KEY(relationship_id, artifact_id),
  FOREIGN KEY(relationship_id, case_id) REFERENCES relationships(id, case_id), FOREIGN KEY(artifact_id, case_id) REFERENCES artifacts(id, case_id));
CREATE TRIGGER IF NOT EXISTS artifacts_guard BEFORE INSERT ON artifacts
  WHEN NEW.run_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM analysis_runs r WHERE r.id=NEW.run_id AND r.case_id=NEW.case_id AND r.evidence_id=NEW.evidence_id AND r.status='completed')
  BEGIN SELECT RAISE(ABORT,'artifact run must be a completed run of the artifact evidence item'); END;
CREATE TRIGGER IF NOT EXISTS artifact_sources_guard BEFORE INSERT ON artifact_sources
  WHEN NOT EXISTS (SELECT 1 FROM artifacts a JOIN observations o ON o.id=NEW.observation_id AND o.case_id=NEW.case_id
                   WHERE a.id=NEW.artifact_id AND a.case_id=NEW.case_id AND a.source_kind='observation' AND o.run_id=a.run_id AND o.evidence_id=a.evidence_id)
  BEGIN SELECT RAISE(ABORT,'artifact source observation does not belong to the artifact run'); END;
CREATE TRIGGER IF NOT EXISTS graph_requests_no_update BEFORE UPDATE ON graph_requests
  BEGIN SELECT RAISE(ABORT,'graph_requests is append-only'); END;
CREATE TRIGGER IF NOT EXISTS graph_requests_no_delete BEFORE DELETE ON graph_requests
  BEGIN SELECT RAISE(ABORT,'graph_requests is append-only'); END;
CREATE TRIGGER IF NOT EXISTS graph_runs_no_update BEFORE UPDATE ON graph_runs
  BEGIN SELECT RAISE(ABORT,'graph_runs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS graph_runs_no_delete BEFORE DELETE ON graph_runs
  BEGIN SELECT RAISE(ABORT,'graph_runs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS artifacts_no_update BEFORE UPDATE ON artifacts
  BEGIN SELECT RAISE(ABORT,'artifacts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS artifacts_no_delete BEFORE DELETE ON artifacts
  BEGIN SELECT RAISE(ABORT,'artifacts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS artifact_sources_no_update BEFORE UPDATE ON artifact_sources
  BEGIN SELECT RAISE(ABORT,'artifact_sources is append-only'); END;
CREATE TRIGGER IF NOT EXISTS artifact_sources_no_delete BEFORE DELETE ON artifact_sources
  BEGIN SELECT RAISE(ABORT,'artifact_sources is append-only'); END;
CREATE TRIGGER IF NOT EXISTS entities_no_update BEFORE UPDATE ON entities
  BEGIN SELECT RAISE(ABORT,'entities is append-only'); END;
CREATE TRIGGER IF NOT EXISTS entities_no_delete BEFORE DELETE ON entities
  BEGIN SELECT RAISE(ABORT,'entities is append-only'); END;
CREATE TRIGGER IF NOT EXISTS entity_artifacts_no_update BEFORE UPDATE ON entity_artifacts
  BEGIN SELECT RAISE(ABORT,'entity_artifacts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS entity_artifacts_no_delete BEFORE DELETE ON entity_artifacts
  BEGIN SELECT RAISE(ABORT,'entity_artifacts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS relationships_no_update BEFORE UPDATE ON relationships
  BEGIN SELECT RAISE(ABORT,'relationships is append-only'); END;
CREATE TRIGGER IF NOT EXISTS relationships_no_delete BEFORE DELETE ON relationships
  BEGIN SELECT RAISE(ABORT,'relationships is append-only'); END;
CREATE TRIGGER IF NOT EXISTS relationship_support_no_update BEFORE UPDATE ON relationship_support
  BEGIN SELECT RAISE(ABORT,'relationship_support is append-only'); END;
CREATE TRIGGER IF NOT EXISTS relationship_support_no_delete BEFORE DELETE ON relationship_support
  BEGIN SELECT RAISE(ABORT,'relationship_support is append-only'); END;
"""


class SqliteRepository(SqlRepositoryBase):
    def __init__(self, db_path) -> None:
        self.db_path = str(db_path)
        c = self._connect()
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            c.executescript(ENGINE_DDL)
            c.executescript(CASE_DDL)
            c.executescript(LICENSE_DDL)
            c.executescript(INCIDENT_DDL)
            c.executescript(RETENTION_DDL)
            c.executescript(HUNT_DDL)
            c.executescript(FLEET_DDL)
            c.executescript(IDENTITY_DDL)
            self._upgrade_raw_stream_check(c)
            if "seq" not in [r[1] for r in c.execute("PRAGMA table_info(graph_runs)")]:   # database created by an earlier Phase 8 build
                c.execute("ALTER TABLE graph_runs ADD COLUMN seq INTEGER NOT NULL DEFAULT 0")   # old rows keep 0: ordered by finished_at, id
        finally:
            c.close()

    @staticmethod
    def _upgrade_raw_stream_check(c) -> None:
        """Phase 13 (the SQLite mirror of PostgreSQL migration 0009): a database created before it has a CHECK that does not allow the stream
        `stdout_crosscheck`. SQLite cannot alter a CHECK, so the table is rebuilt inside ONE transaction (rows copied unchanged, append-only
        triggers recreated); a failure rolls everything back."""
        row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='run_raw_outputs'").fetchone()
        if row is None or "stdout_crosscheck" in row[0]:
            return
        c.execute("PRAGMA foreign_keys=OFF")        # the rows are copied unchanged; the pragma cannot be switched inside a transaction
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute("DROP TRIGGER IF EXISTS run_raw_outputs_no_update")
            c.execute("DROP TRIGGER IF EXISTS run_raw_outputs_no_delete")
            c.execute("ALTER TABLE run_raw_outputs RENAME TO run_raw_outputs_pre13")
            c.execute(_RAW_OUTPUTS_DDL)
            c.execute("INSERT INTO run_raw_outputs(run_id,stream,relpath,size_bytes,sha256,truncated) "
                      "SELECT run_id,stream,relpath,size_bytes,sha256,truncated FROM run_raw_outputs_pre13")
            c.execute("DROP TABLE run_raw_outputs_pre13")
            for ev in ("UPDATE", "DELETE"):
                c.execute(f"CREATE TRIGGER IF NOT EXISTS run_raw_outputs_no_{ev.lower()} BEFORE {ev} ON run_raw_outputs "
                          "BEGIN SELECT RAISE(ABORT,'run_raw_outputs is append-only'); END")
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        finally:
            c.execute("PRAGMA foreign_keys=ON")

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def _begin_sql(self) -> str:
        return "BEGIN IMMEDIATE"  # takes the write lock up front: appends are serialized
