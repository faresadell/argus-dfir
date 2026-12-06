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

Timeline (`graph/timeline.py`, rule `timeline` v2 since Phase 14, see section 8h): artifacts with a UTC instant sorted by it; artifacts without one are listed separately as `unanchored`, never placed by guess.
Conflicting timestamps for one record identity are emitted as a `conflicting_timestamps` relationship with assurance `conflict` (enforced by a CHECK constraint).

## 6. Storage (migration `0006_evidence_graph.sql`; SQLite mirror in `repository.py`)
Tables: `graph_requests`, `graph_runs`, `artifacts`, `artifact_sources`, `entities`, `entity_artifacts`, `relationships`, `relationship_support`.
- Append-only triggers (no UPDATE/DELETE) on all graph data tables.
- Composite foreign keys `(id, case_id)` on every parent reference, so a row can never point at another case's row. This required new `UNIQUE (id, case_id)` constraints on the EXISTING `evidence_items`, `analysis_runs` and `observations` (redundant with their primary keys; migration fails loudly if existing data violates them, which it cannot).
- Triggers: an artifact's run must be a completed run of the same evidence and case; a source observation must belong to the artifact's run.
- Partial unique index: one succeeded run per request. CHECKs: `assurance='conflict'` iff `rel_type='conflicting_timestamps'`; a self-relationship is allowed only for `conflicting_timestamps`.
- "A relationship needs at least one supporting artifact" is enforced by the repository AND, on PostgreSQL, by migration `0007_graph_relationship_support.sql`: a DEFERRABLE INITIALLY DEFERRED constraint trigger `relationships_need_support` raises `check_violation` at COMMIT when a relationship row has no `relationship_support` row in the same transaction (support added in a later transaction does not rescue it; tested with a positive control). Threat model / remaining boundary (negative tests in `DatabaseEnforcement`): rows that existed before 0007 are not revalidated; a superuser or the table owner can disable or drop the trigger and then write an unsupported relationship (demonstrated by a test); the application roles (`argus_api`, `argus_worker`) cannot disable it (tested). SQLite has no deferred triggers, so there enforcement is the repository only.
- Roles: API role `SELECT` on graph tables and `INSERT` on `graph_requests`; worker role `INSERT` on the result tables (`deploy/postgres/grants_*.sql`). Raw-SQL attacks and role privileges are tested on real PostgreSQL.
- Serialization: `pg_advisory_xact_lock` (`argus:graph`) around request and result writes.

## 7. Authorization and isolation
`GRAPH_REQUEST` / `GRAPH_READ` are examiner-only (admin has none). Every read is case-scoped; foreign ids are indistinguishable from missing ones (tested against each endpoint). The API never returns raw evidence bytes or storage paths; provenance exposes only `job_id`, `attempt`, `backend` of the worker provenance.

## 8. Reports
Report format v2 adds `correlations` (`not_computed` or `computed`: graph run, relationships with support, entities, duplicates, timeline, rules). Built from persisted rows only (caps: 1000 relationships and, since Phase 14, 1000 dated plus 1000 undated timeline entries; truncation is stated in the report's top-level `limitations`, not inside `correlations`). Format v1 reports remain readable and renderable.
The report describes the LATEST succeeded run of the case. Stored rows written under other rule/normalizer versions than that run used, rows of evidence that is no longer `available`, and relationships that lost a supporting artifact that way are left out and counted in `limitations`; they remain in the database and in the API list endpoints (which return all persisted rows of the case, each carrying its rule/normalizer version).

## 8a. Freshness, staleness and versions (Phase 9)
Every graph row in an API response (run, artifact, entity, membership, relationship, timeline entry) carries a `freshness` object `{status, reasons:[{code,detail}], latest_run_id, ...}`.
- **Run status:** `current` (latest run, input digest equals the digest of the current recorded data, and schema/rule/timeline/normalizer versions equal those of the running code); `stale` (latest run, but reasons `input_data_changed` and/or `version_changed`, with the evidence ids or the exact version change, e.g. `rule connection_peer 1 -> 2`); `superseded` (any earlier run, reason `newer_run_exists`). "Latest" is the highest `seq` (graph_runs.seq, assigned max+1 under the graph advisory lock, i.e. COMMIT ORDER, not wall clock; UNIQUE and NOT NULL in 0007).
- **Row status**, judged against the latest run, precedence `source_unavailable` (its evidence is quarantined or otherwise not `available`) > `superseded` (written under other rule/normalizer/schema versions than the latest run used) > `stale` (the latest run itself is stale) > `current`.
- **Lists hide history by default:** artifacts, entities, relationships and timeline return only `current` and `stale` rows; `?include_history=true` returns `superseded` and `source_unavailable` rows too (timeline reports `history_omitted`). A row fetched by id is always returned with its status. Nothing is deleted: history and provenance stay in the database.
- `GET /v1/cases/{id}/graph/status` returns `state` (`not_computed` | `current` | `stale`), the latest run with its freshness, and row counts per status.
- Reports use the same rules: stale reasons go into `limitations`, `superseded`/`source_unavailable` rows are left out and counted.
- Not detectable: changing rule LOGIC without bumping its version. A deployment that adds a rule or normalizer makes every earlier run `stale` (`version_changed`) until the graph is recomputed; this is intended.
- Identical pending requests are de-duplicated atomically inside the advisory lock (`request_graph` returns the existing request id); tested with 8 concurrent threads on PostgreSQL.

## 8b. Legacy rows
Data written before migration 0006 can contain rows inconsistent about their case (the old per-column foreign keys allowed an observation of case B on a run of case A, or a run of case A on evidence of case B). The migration does not alter or reject them. The engine EXCLUDES such runs/observations and reports each exclusion in the run's `notes`; they are never attributed to a case (tested on a restored copy, `tests/integration/test_postgres_migration_0006_upgrade.py`). A recording that the database still rejects counts as a failed attempt (max 3) instead of being retried silently.

## 9. Tests
`tests/unit/test_graph_*.py`, `tests/graph/test_graph_correlation.py` (SQLite logic), `tests/graph/test_graph_postgres.py` (same logic on real PostgreSQL 16 and with split API/worker roles, DB-level attacks as superuser, concurrent workers, mid-record rollback, attempt exhaustion, role privileges), `tests/api/test_api_graph.py` (real HTTP, real worker, real ExifTool).
Mutation checks performed manually: removing the support requirement or the permission check fails tests; removing the app-level cross-case or unique-success check alone does NOT (the database layer still rejects), while removing both app and database layers fails the PostgreSQL enforcement and concurrency tests.

## 8c. qpdf normalization (Phase 9)
Normalizer `qpdf-structure` v1 reads the persisted qpdf observations and emits ONLY `content_timestamp` artifacts for `Info:CreationDate` and `Info:ModDate` (meanings identical to ExifTool's PDF meanings, so the same claim from either tool compares equal). Rules:
- qpdf's `u:` text-string prefix is stripped; any other prefix (binary `b:`) is skipped with a note.
- `time.original` is the raw PDF date string. Only a COMPLETE `D:YYYYMMDDHHMMSS` date-time is accepted; a truncated date (`D:202405`) is `unparseable` (no default is filled in). A date without a zone is `no_timezone` with `utc` empty: UTC is never assumed. A stated zone (`Z`, `+02'00'`, `+02'`, `+02`, `+0200`) gives `explicit_offset` and a UTC value; offsets beyond +-14:00 or minutes above 59 are `unparseable`.
- Creator/Producer and other fields are NOT artifacts (that would need a new artifact type, i.e. a schema version bump); they stay as observations and raw output.
- Why qpdf: `pdfinfo -isodates` was tested and rejected (prints a date with no zone as `...Z` and drops minutes of offsets); `qpdf --json` returns the raw strings.

Rule `claimed_time_match` v1: groups anchored `content_timestamp` artifacts by `(meaning, utc)`; an entity `claimed_time` (key `meaning|utc`) is created only when at least TWO DISTINCT evidence items make the same claim (two tools on one file are not corroboration). Memberships only, no relationship; assurance `bounded_inference`; it says that two files CLAIM the same instant, not that either claim is true or that the files are related. Unanchored timestamps are not evaluated and are listed in the run notes.
`duplicate_groups` fix: for time-bearing types the grouping key now includes the original time text (two files with the same field but different dates were previously grouped as duplicates).

## 8d. Sleuth Kit normalization and `fs_entry_match` (Phase 10)
Schema version is now 2: new artifact type `filesystem_timestamp` (attrs `path`, `inode`, `entry_type`, `meaning`, `size_bytes`, `fs_type`, `state`) and new time basis `epoch_utc` (a POSIX-epoch count IS an absolute instant by the definition of the ext inode format; text without an offset still never gets it). **Each type records the schema version that introduced it** (`since`): `artifact.schema_version`, fingerprints and therefore ids of the 9 older types are byte-identical to Phase 9 (golden test `test_bumping_the_global_schema_version_...`), otherwise a recompute would fail with "artifact id exists with different content". Freshness judges a row against the version of ITS type (a first draft compared with the global version and demoted every old row to `superseded`; found by the existing freshness tests and covered by a named regression test).
Normalizer `sleuthkit-fls` v1: per entry, one artifact for each of atime/mtime/ctime/crtime that the tool printed (0 = nothing); meanings "filesystem access time (atime)", "... modification time (mtime)", "... inode change time (ctime)", "... creation time (crtime)"; `$OrphanFiles` (virtual) and invalid-UTF-8 names yield nothing (note recorded); `state` is `deleted_marker` only if TSK appended its suffix. Values are copied, never derived; no timezone is involved (epoch).
Rule `fs_entry_match` v1: same path text + same size + same mtime instant, entry type file, state `listed`, in at least TWO distinct evidence items of the case -> membership in an `fs_entry_state` entity (key = canonical JSON of path, size, mtime), assurance `bounded_inference`, no relationship. It means "the two filesystems list an entry with equal path/size/mtime" (e.g. unchanged between two snapshots, or two installs from the same media); content is NOT compared. The timeline shows the timestamps automatically.

## 8e. Result quality and `disk_partition` (Phase 11)
Schema version is now 4. Version 3 added the attribute `listing` (`no_issue_detected|uncertain|known_incomplete`) to `filesystem_timestamp` (type version 3); version 4 added the type `disk_partition` (attrs `scheme`=dos, `table`, `entry`, `type_code`, `description`, `start_sector`, `end_sector`, `length_sectors`, `sector_size_bytes`=512, `table_quality`; no time block; identity scheme/table/entry/start/length). Types keep the version that introduced them, so older rows are byte-identical (golden test).
Normalizer `sleuthkit-fls` is v2: it reads `fls:quality`, copies the quality into `listing` and cites the quality observation. A run without a valid quality record gets artifacts without `listing` plus a note ("not assessed"). Normalizer `sleuthkit-mmls` v1: one `disk_partition` per row whose slot is `<table>:<entry>`; the table row, the extended container and unallocated space yield nothing. Artifact ids include the normalizer version, so a bump creates new rows; old graph runs become `stale` (`version_changed`), old rows `superseded` and kept. No rule uses `disk_partition` yet (no relationship is claimed between a partition and a filesystem). The report adds a limitation per completed run stating the quality and that completeness is not verified.

## 9a. What is real forensic-tool output and what is synthetic
| Test | Input |
|---|---|
| `tests/api/test_api_graph.py` | REAL: uploaded JPEG, REAL ExifTool run through the worker, real HTTP |
| `tests/graph/test_graph_sleuthkit.py` (RealFlsGraph) | REAL: ext4 images built by mke2fs/debugfs, REAL `fls` 4.14.0 executed, real adapter, recording and worker graph computation; also on PostgreSQL 16 with one and with split roles |
| `tests/unit/test_sleuthkit_adapter.py` | REAL recorded `fls` output (`tests/fixtures/sleuthkit`) for the format facts; malformed inputs marked SYNTHETIC inline |
| `tests/integration/test_sleuthkit_real.py` | REAL `fls` live + fixture/image-hash drift detection |
| `tests/isolation/test_worker_sleuthkit.py` | REAL worker + REAL runc + REAL `fls`, both seccomp modes |
| `tests/api/test_api_sleuthkit.py` | REAL over HTTP (also split-role PostgreSQL): upload, analysis, graph, artifacts, timeline, report, access control, quarantine |
| `tests/graph/test_graph_qpdf.py` (RealQpdfGraph) | REAL: hand-built reproducible PDFs, REAL qpdf (and ExifTool) executed, real adapter, real recording and worker computation |
| `tests/graph/test_graph_qpdf.py` (ClaimedTimeRuleSynthetic) | SYNTHETIC ExifTool-shaped observation rows for rule branches |
| `tests/unit/test_qpdf_adapter.py` | REAL recorded qpdf 11.9.0 output (`tests/fixtures/qpdf`) for most cases; inputs labelled SYNTHETIC inline |
| `tests/integration/test_qpdf_real.py` | REAL qpdf run live; also re-generates and compares the recorded fixtures (drift detection) |
| `tests/isolation/test_worker_qpdf.py` | REAL worker + REAL runc + REAL qpdf, denylist and allowlist seccomp, persisted run/observations/raw output/provenance |
| `tests/graph/*` Exif cases (`exif_run`, `Normalization`, `Timestamps` using `ExifIFD:*`) | exiftool-shaped observation rows written by the test (not executed output); evidence-record artifacts come from real ingested files |
| `tests/graph/*` process/network/host-event/conflict/peer tests, reports with relationships | SYNTHETIC: TEST DOUBLE normalizer `test-sys` (`tests/support_graph.py`); no shipped tool produces this data |
| `tests/integration/test_postgres_migration_0006_upgrade.py` | SYNTHETIC rows inserted with SQL into a real PostgreSQL 16 restored from a real pg_dump |
| `tests/unit/test_graph_*.py` | SYNTHETIC in-memory artifacts |
Everything runs against the real service, repositories (SQLite and PostgreSQL 16), worker and rules; "synthetic" refers only to the input records.

## 10. Limitations (not hidden)
- Only the evidence-record, ExifTool, qpdf and Sleuth Kit normalizers ship. Sleuth Kit contributes filesystem timestamps only (no hashes, no deleted-file recovery, no partitions). qpdf contributes embedded-date claims only; it produces no processes, connections or host events.
- (Phase 8 statement, still true for those rules:) No shipped tool yet emits processes, network connections or host events, so rules `process_identity`, `connection_peer`, `process_connection` and the host-event handling are validated with a clearly labelled TEST DOUBLE normalizer (`tests/support_graph.py`), NOT with real forensic tool output.
- Staleness covers data changes and version changes (section 8a); a change of rule logic without a version bump is not detected.
- Two workers may pick the same oldest request; the loser is rejected by the one-succeeded-run constraint (harmless, tested).
- Whole-case computation in memory: no incremental graph and no size ceiling beyond the report caps; very large cases are untested.
- Rules are exact-match and conservative; they will miss real relationships (fuzzy paths, renamed files, clock skew beyond the window).
- Compatibility: new UNIQUE constraints on shared tables and report format v2 (consumers must tolerate the additional `correlations` key).

## 8f. Partition-aware filesystem entries (Phase 12)
`SCHEMA_VERSION` is 5. `filesystem_timestamp` gains `partition_artifact_id`, `partition_slot`, `partition_start_sector` (identity includes `partition_start_sector`, `since` 5). Normalizer `sleuthkit-fls` is v3 (reads `fs:partition`; a run of the partition tool without a valid `fs:partition` observation yields nothing plus a note) and the new `sleuthkit-fls-partition` v1 handles tool `sleuthkit_fls_partition`. Entries are linked to the evidence, the partition artifact and the run, and cite the `fs:partition` and quality observations.
Freshness: because the type version and the normalizer version changed, graph runs made before Phase 12 become `stale` on the next compute; their rows are marked `superseded` and kept (history stays available). The current run is chosen by the deterministic `seq` order, not by wall-clock. A failed rerun records no graph and leaves the previous valid one current. Correlation is not causation: partition membership of an entry is a source fact, not a conclusion about a user's action.

## 8g. Filesystem entry states (Phase 13)
Schema version 6 adds artifact type `filesystem_entry` (identity: path, inode, allocation, partition_start_sector; `content` is always `not_examined`). `filesystem_timestamp` gains optional `allocation`, `name_origin`, `metadata_attribution`, `crosscheck` attributes; its `since` stays 5, so existing fingerprints and artifact ids are unchanged. Reallocated and ambiguous entries get no timestamps. Normalizers are `sleuthkit_fls` v4 and `sleuthkit_fls_partition` v2; the version change makes older graph runs stale (history kept, rows superseded, latest run by `seq`). Duplicate identities are skipped with a note. Legacy Phase 11/12 observations are upgraded conservatively.


## 8h. Forensic timeline and cross-artifact correlation (Phase 14)
**Timeline v2** (`graph/timeline.py`; the timeline rule version is part of the run's `rule_versions`, so a version change makes older runs `stale` with the exact change `timeline 1 -> 2`; history is kept).
- *Interpretation* (every entry, never a guess): `reported_with_offset` (source text states the offset), `derived_epoch` (epoch seconds, absolute by the format's definition; ext2/3/4 inode times), `derived_companion_offset` (offset from a companion field of the same record), `ambiguous_no_timezone` (local time, zone unknown: NOT placed on the UTC axis, never assumed UTC), `uninterpretable` (invalid text, e.g. EXIF `0000:00:00`: raw text kept), `no_time_attributed` (a `filesystem_entry`: the listing carries no time for it, e.g. a reallocated or ambiguous name).
- *Precision*: `recorded_resolution` is derived from the recorded text only (`whole_seconds`, `fraction_digits:N`); the resolution of the source clock or filesystem is not known from it and is never stated.
- *Order*: dated entries ascending by UTC instant, ties by artifact id (a deterministic tie-break with NO meaning; equal instants carry `same_instant_count` > 1). Undated entries: evidence id, interpretation, artifact id. Query bounds `start`/`end` are canonicalised to the stored fixed-width form before comparing (the boundary instant is inside both bounds); `start` after `end` is refused.
- *Bounds*: `limit` 1-1000 (default 200), `offset` 0-100000, `undated_limit`, `undated_offset` likewise; `totals` count all matches and `paging.*.next_offset` says where to continue. (Superseded in Phase 15, section 8i: filtering, ordering and paging now happen in the database and nothing is refused for size.)
- *Provenance per entry*: artifact id, evidence, analysis run, analysis job (`job_id`, looked up for the returned page), tool and version, normalizer and version, source observation ids, partition (`partition_start_sector`, `partition_artifact_id`), listing quality, allocation state, per-entry `limitations`, `freshness`.
- *Filesystem limits stated per entry*: mtime can be set by software; atime may not be updated on every access; ctime is an inode change time, not a creation time; crtime exists on ext4 only; a deletion marker is NOT a deletion time and no deletion time is ever inferred; clocks of different sources may be skewed (not modelled).

**New correlation rules** (both `exact_identity`, memberships only, no relationships, no scores):
- `fs_entry_identity` v1 -> entity `fs_listing_entry`: a `filesystem_entry` and the `filesystem_timestamp` artifacts of the SAME evidence, SAME analysis run, same partition start sector, same inode and identical path. It never matches across runs, evidence items or cases and never uses names, sizes or nearby times alone; two entries for one key, or timestamps without an entry (pre-Phase 13 data), are not evaluated (noted, at most 50 artifact ids per note).
- `partition_membership` v1 -> entity `disk_partition`: the `disk_partition` artifact of the same evidence with exactly the entry's `partition_start_sector` (and, when the entry records the partition artifact id it was listed from, exactly that id) plus the entries listed from it. Several partition artifacts with the same start, or a different recorded id, make it ambiguous: nothing is created and it is noted.
- Existing rules are unchanged. A correlation is not causation, and an ordering is not a causal order; the API (`limitations`), the report and these docs say so.
- No migration: entity and relationship types are free text in the schema (migration 0006 only requires non-empty). The change is versioned through `rule_versions` (two new rules, timeline 2), so a Phase 13 database shows its latest run as `stale/version_changed` until the graph is recomputed; artifact ids and fingerprints are unchanged (golden-tested).


## 8i. Phase 15: bounded timeline retrieval (no new rule, no migration, same ids and fingerprints)
- Filtering (evidence, UTC window, freshness visibility), ordering and the page cut happen in SQL (`repository_graph.timeline_page`), on SQLite and PostgreSQL 16 (PG uses `COLLATE "C"` so text order equals the Python/SQLite byte order). Only the rows of the requested page become Python objects. The Phase 14 in-memory path (`timed`, 250000 refusal) is removed. The in-memory `build_timeline` stays as the reference used by tests and by the report builder.
- Visibility: `Freshness.visible_sql()` is the SQL form of the existing head/visibility rule (latest run per evidence/normalizer/type; artifact freshness depends only on evidence availability, normalizer version against the version recorded by the latest run, and schema version against the type's version). Equivalence with the Python rule is tested on SQLite and PG16 (split roles too), including stale, superseded, source_unavailable and `include_history`. Nothing about artifact ids, fingerprints or freshness semantics changed (the Phase 11/12 golden fingerprint tests still pass).
- Paging: keyset cursor over (utc, artifact id) for dated entries and (evidence id, interpretation, artifact id) for undated ones; see API.md "Phase 15 additions" for validation and the consistency guarantees (no snapshot).
- Counts: `totals` and `same_instant_count` are computed by the database per request (COUNT scans over the case's timeline candidates) and are the part of the cost that still grows with case size; see PHASE15_REVIEW.md for measurements. `Freshness.__init__` still computes the current input digest (reads evidence, runs, observations) per request: unchanged and not optimized.
- Not changed: report generation (`build_correlations`) still loads all case artifacts into memory and uses the in-memory timeline. Large cases through the report path remain unbounded.

## Verified / inferred label (L6)

Every relationship and entity membership returned by the API, and every relationship in the case report, carries `epistemic`:
`exact_identity` → `verified`, `bounded_inference` → `inferred`, `conflict` → `conflict`. A membership takes the assurance its rule
declares; an unknown rule is never labelled `verified`. The label restates `assurance` in plain words; it adds no new claim. See
`docs/INVESTIGATION_MANAGER.md`.
