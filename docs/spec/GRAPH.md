# Evidence graph & correlation engine (Phase 8)

Status: implemented and tested; NOT production-ready. Branch `feature/phase8-evidence-graph`. No frontend, no AI agents.

## 1. Purpose and non-goals
Connects artifacts extracted from recorded tool runs (different evidence items and tools) into a persistent, traceable graph.
Every graph row is derived from persisted observations of completed analysis runs; nothing is typed in by hand and there is no
sample data. A correlation is **not causation**: relationships record which artifacts support a link and by which deterministic
rule, never why two things are related.

## 2. Pipeline
1. `POST /v1/cases/{id}/graph/requests` (examiner only) records a `graph_request` (bounded, deduplicated). The API process computes nothing.
2. The worker (`run_graph_once`) re-checks the requester (still enabled, still a case member, still holds `GRAPH_REQUEST`),
   normalizes observations into artifacts, runs the rules, and persists the run, artifacts, entities, relationships and an audit
   entry in ONE transaction (`record_graph_result`). Failures are recorded (`record_graph_failure`); an error prefixed `final:` is not retried; at most 3 attempts.
3. Reads (`/v1/cases/{id}/artifacts|entities|relationships|timeline|graph/runs`, `/v1/artifacts/{id}[/provenance]`, `/v1/entities/{id}`, `/v1/relationships/{id}`) serve persisted rows only.
Recomputation is idempotent: ids are deterministic uuid5 values - artifacts over (case, source kind, source ids, normalizer, normalizer version, type, index), entities over (case, type, key), relationships over (case, rule, rule version, type, endpoints, supporting artifacts) - and rows are written `ON CONFLICT DO NOTHING`. A new rule or normalizer VERSION therefore yields new ids; earlier rows stay as history.

## 3. Normalized artifact model (schema v1, `graph/schema.py`)
Types: `file`, `process`, `network_connection`, `ip_address`, `user_account`, `host`, `host_event`, `device`, `content_timestamp`.
Each artifact keeps: case, evidence id, run id (empty for evidence-record artifacts), `source_kind` (`observation` or `evidence_record`), tool and tool version, normalizer and normalizer version, source observation ids (`artifact_sources`), `record_ref` (source location/record id), `raw` (the verbatim source observations), `time` (original timestamp text, timezone basis, UTC only when justified), and a fingerprint (used only to group duplicates).
Rules (tests: `tests/unit/test_graph_schema.py`, `tests/graph/test_graph_correlation.py::Normalization`):
- Unknown attributes are rejected; unknown VALUES are omitted, never null, never guessed.
- Timestamps: the original text is always kept. A UTC instant is produced only when the source states an offset (`explicit_offset`) or a companion offset field (`companion_offset`).
  `no_timezone` and `unparseable` leave `utc` empty - UTC is never assumed. ExifTool `File:*` dates describe the working copy and are ignored.
- Duplicates are kept as separate artifacts and tied to one entity; nothing is merged or deleted.

## 4. Assurance values (no numeric confidence)
- `exact_identity`: The rule's identity key matched exactly. The records describe the same thing under that key; this is not a statement about causation.
- `bounded_inference`: Matched under the documented conditions of the rule, which are not identity. Circumstantial, not proof.
- `conflict`: The records disagree; the disagreement is recorded and not resolved.

`independent_sources` is computed on read from distinct evidence ids, not stored.

## 5. Rules v1
### `file_hash_match` v1 - Identical file content
- **Inputs:** `file` artifacts with a sha256 attribute (from evidence records or tool output).
- **Conditions:** SHA-256 values are exactly equal (lowercase hex, 64 chars). Artifacts from different evidence items in the SAME case with the same hash become members of one `file_content` entity.
- **Limitations:** Says only that the bytes hashed are identical. Says nothing about file names, paths, ownership, timing or how the copies came to exist. Artifacts without sha256 are not evaluated. Never crosses cases.
- **Assurance emitted:** exact_identity

### `process_identity` v1 - Same process instance
- **Inputs:** `process` artifacts with host, pid and a start time whose UTC value is anchored (the source stated the offset).
- **Conditions:** host, pid and start time (UTC, microsecond text) are exactly equal. The start time is part of the identity because pids are reused.
- **Limitations:** Artifacts missing host, pid or an anchored start time are NOT evaluated (never matched on pid alone). Two sources that record the same process with different start times are not merged. Clock skew between hosts is not modelled.
- **Assurance emitted:** exact_identity

### `record_identity` v1 - Same host event record; conflicting timestamps
- **Inputs:** `host_event` artifacts with host, record_id and provider or channel.
- **Conditions:** host, provider-or-channel and record_id are exactly equal. If members carry anchored times that differ, a `conflicting_timestamps` relationship records the disagreement (assurance `conflict`) listing every differing artifact.
- **Limitations:** Does not decide which timestamp is right. Members without an anchored time cannot conflict and are listed as not compared. Record ids are only unique per host and log; artifacts missing any of the three fields are not evaluated.
- **Assurance emitted:** exact_identity, conflict

### `connection_peer` v1 - Two ends of one network connection
- **Inputs:** `network_connection` artifacts with host, protocol (tcp/udp), local and remote ip+port, and an anchored time.
- **Conditions:** Hosts differ; protocols equal; A.local == B.remote and A.remote == B.local (ip and port); anchored times differ by at most `peer_window_seconds` (default 5).
- **Limitations:** Endpoint reversal inside a window is circumstantial: NAT, proxies, port reuse and short-lived connections can produce false pairs, and a true pair can be missed when clocks differ by more than the window. Not evaluated without a host or an anchored time. If one connection matches several candidates, every pair is recorded (none is preferred).
- **Assurance emitted:** bounded_inference

### `process_connection` v1 - Connection attributed to a process
- **Inputs:** `network_connection` artifacts with host, pid and an anchored time, and process entities (from process_identity) on the same host.
- **Conditions:** Exactly one process entity on that host has that pid and a start time at or before the connection time.
- **Limitations:** A process end time is not known, so a later process with a reused pid cannot be excluded by time alone: when more than one entity qualifies, NO relationship is created (recorded as not evaluated). Also not created when none qualifies.
- **Assurance emitted:** bounded_inference

Timeline (`graph/timeline.py`): artifacts with a UTC instant sorted by it; artifacts without one are listed separately as `unanchored`, never placed by guess.
Conflicting timestamps for one record identity are emitted as a `conflicting_timestamps` relationship with assurance `conflict` (enforced by a CHECK constraint).

## 6. Storage (migration `0006_evidence_graph.sql`; SQLite mirror in `repository.py`)
Tables: `graph_requests`, `graph_runs`, `artifacts`, `artifact_sources`, `entities`, `entity_artifacts`, `relationships`, `relationship_support`.
- Append-only triggers (no UPDATE/DELETE) on all graph data tables.
- Composite foreign keys `(id, case_id)` on every parent reference, so a row can never point at another case's row. This required new `UNIQUE (id, case_id)` constraints on the EXISTING `evidence_items`, `analysis_runs` and `observations` (redundant with their primary keys; migration fails loudly if existing data violates them, which it cannot).
- Triggers: an artifact's run must be a completed run of the same evidence and case; a source observation must belong to the artifact's run.
- Partial unique index: one succeeded run per request. CHECKs: `assurance='conflict'` iff `rel_type='conflicting_timestamps'`; a self-relationship is allowed only for `conflicting_timestamps`.
- "A relationship needs at least one supporting artifact" is enforced by the repository (`_insert_relationship`) and the worker path ONLY; the database schema does not enforce it, so a superuser or a future writer that bypasses the repository could insert an unsupported relationship (tested only through the repository).
- Roles: API role `SELECT` on graph tables and `INSERT` on `graph_requests`; worker role `INSERT` on the result tables (`deploy/postgres/grants_*.sql`). Raw-SQL attacks and role privileges are tested on real PostgreSQL.
- Serialization: `pg_advisory_xact_lock` (`argus:graph`) around request and result writes.

## 7. Authorization and isolation
`GRAPH_REQUEST` / `GRAPH_READ` are examiner-only (admin has none). Every read is case-scoped; foreign ids are indistinguishable from missing ones (tested against each endpoint). The API never returns raw evidence bytes or storage paths; provenance exposes only `job_id`, `attempt`, `backend` of the worker provenance.

## 8. Reports
Report format v2 adds `correlations` (`not_computed` or `computed`: graph run, relationships with support, entities, duplicates, timeline, rules). Built from persisted rows only (caps: 1000 relationships and 5000 timeline entries; truncation is stated in the report's top-level `limitations`, not inside `correlations`). Format v1 reports remain readable and renderable.
The report describes the LATEST succeeded run of the case. Stored rows written under other rule/normalizer versions than that run used, rows of evidence that is no longer `available`, and relationships that lost a supporting artifact that way are left out and counted in `limitations`; they remain in the database and in the API list endpoints (which return all persisted rows of the case, each carrying its rule/normalizer version).

## 8a. Staleness and versions
A run is reported `stale` when (a) its input digest differs from the digest of the current recorded data (new/changed evidence, runs, quarantine; `stale_data_changed`), or (b) the running code has other schema, timeline, rule or installed-normalizer versions than the run recorded (`stale_versions_changed`, e.g. `rule connection_peer 1 -> 2`). Changing rule LOGIC without bumping its version is not detectable. The API does not expose a staleness flag (only reports do).

## 8b. Legacy rows
Data written before migration 0006 can contain rows inconsistent about their case (the old per-column foreign keys allowed an observation of case B on a run of case A, or a run of case A on evidence of case B). The migration does not alter or reject them. The engine EXCLUDES such runs/observations and reports each exclusion in the run's `notes`; they are never attributed to a case (tested on a restored copy, `tests/integration/test_postgres_migration_0006_upgrade.py`). A recording that the database still rejects counts as a failed attempt (max 3) instead of being retried silently.

## 9. Tests
`tests/unit/test_graph_*.py`, `tests/graph/test_graph_correlation.py` (SQLite logic), `tests/graph/test_graph_postgres.py` (same logic on real PostgreSQL 16 and with split API/worker roles, DB-level attacks as superuser, concurrent workers, mid-record rollback, attempt exhaustion, role privileges), `tests/api/test_api_graph.py` (real HTTP, real worker, real ExifTool).
Mutation checks performed manually: removing the support requirement or the permission check fails tests; removing the app-level cross-case or unique-success check alone does NOT (the database layer still rejects), while removing both app and database layers fails the PostgreSQL enforcement and concurrency tests.

## 9a. What is real forensic-tool output and what is synthetic
| Test | Input |
|---|---|
| `tests/api/test_api_graph.py` | REAL: uploaded JPEG, REAL ExifTool run through the worker, real HTTP |
| `tests/graph/*` Exif cases (`exif_run`, `Normalization`, `Timestamps` using `ExifIFD:*`) | exiftool-shaped observation rows written by the test (not executed output); evidence-record artifacts come from real ingested files |
| `tests/graph/*` process/network/host-event/conflict/peer tests, reports with relationships | SYNTHETIC: TEST DOUBLE normalizer `test-sys` (`tests/support_graph.py`); no shipped tool produces this data |
| `tests/integration/test_postgres_migration_0006_upgrade.py` | SYNTHETIC rows inserted with SQL into a real PostgreSQL 16 restored from a real pg_dump |
| `tests/unit/test_graph_*.py` | SYNTHETIC in-memory artifacts |
Everything runs against the real service, repositories (SQLite and PostgreSQL 16), worker and rules; "synthetic" refers only to the input records.

## 10. Limitations (not hidden)
- Only the evidence-record and ExifTool normalizers ship. No shipped tool yet emits processes, network connections or host events, so rules `process_identity`, `connection_peer`, `process_connection` and the host-event handling are validated with a clearly labelled TEST DOUBLE normalizer (`tests/support_graph.py`), NOT with real forensic tool output.
- Staleness covers data changes and version changes (section 8a); a change of rule logic without a version bump is not detected.
- Two workers may pick the same oldest request; the loser is rejected by the one-succeeded-run constraint (harmless, tested).
- Whole-case computation in memory: no incremental graph and no size ceiling beyond the report caps; very large cases are untested.
- Rules are exact-match and conservative; they will miss real relationships (fuzzy paths, renamed files, clock skew beyond the window).
- Compatibility: new UNIQUE constraints on shared tables and report format v2 (consumers must tolerate the additional `correlations` key).
