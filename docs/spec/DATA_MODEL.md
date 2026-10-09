# Data Model (PostgreSQL)

Conventions: UUID primary keys; all timestamps `timestamptz` in UTC; original time and
timezone kept alongside. Append-only tables get UPDATE/DELETE revoked from the application role.

## Identity and access
- `users(id, username, email, password_hash, is_active, created_at)`
- `roles(id, name)` : admin, lead, analyst, reviewer, viewer
- `case_members(case_id, user_id, role_id)` : all case data access checks membership

## Cases and evidence
- `cases(id, name, description, status, created_by, created_at, legal_basis_ack_by, legal_basis_ack_at)`
- `evidence_items(id, case_id, parent_evidence_id NULL, derivation_kind NULL, derivation_job_id NULL,
  derived_path NULL, original_filename, storage_uri, size_bytes, sha256, sha1, md5,
  detected_kind, declared_kind, uploaded_by, uploaded_at, source_description, state)`
  - Derived evidence has `parent_evidence_id`, `derivation_job_id` and `derived_path` (all required together).
- `upload_sessions(id, case_id, user_id, declared_size, received_bytes, chunk_size, state, created_at)`
- `integrity_checks(id, evidence_id, algo, expected, computed, result, context, job_id NULL, at)`
- `custody_events(id, seq, evidence_id, action, actor_id, at, details, prev_hash, entry_hash)` append-only chain

## Analysis
- `tools(id, name, version, license, binary_sha256, image_digest)`
- `analysis_jobs(id, evidence_id, analyzer_id, analyzer_version, tool_id, params, status,
  queued_at, started_at, finished_at, exit_code, resource_usage, coverage)`
  status: queued, running, succeeded, partial, failed, unsupported
- `raw_outputs(id, job_id, uri, sha256, size_bytes)`
- `artifacts(id, case_id, evidence_id, job_id NOT NULL, raw_output_id NOT NULL, tool_id NOT NULL,
  type, schema_version, location_kind, location_value, fields jsonb, parser_version, synthetic bool DEFAULT false)`
- `events(id, case_id, artifact_id, ts_utc, ts_original, tz_original, tz_note, reliability, category, summary)` partitioned by time

## Intelligence
- `entities(id, case_id, type, canonical_key, attributes)`
- `entity_artifacts(entity_id, artifact_id, role)`
- `relations(id, case_id, src_entity, dst_entity, type, state, rule_id, rule_version, score,
  analyst_status, reviewed_by, reviewed_at, rationale)` state: candidate, probable, confirmed
- `relation_support(relation_id, artifact_id, role)` : a relation with no support rows is invalid (checked at write)
- `iocs(id, case_id, type, value, defanged, source_artifact_id, confidence)`

## Findings and reports
- `findings(id, case_id, title, severity, interpretation, confidence, confidence_reasons, limitations, status, author_id, reviewer_id)`
- `finding_evidence(finding_id, artifact_id NULL, relation_id NULL, note)` : accepted findings require at least one row
- `finding_revisions(id, finding_id, revision, snapshot, at, by)`
- `reports(id, case_id, template, version, generated_by, generated_at, snapshot_uri, content_sha256, pdf_uri, signature)`
- `report_findings(report_id, finding_id, finding_revision)`

## Audit
- `audit_log(id, seq, ts, actor_id, action, object_type, object_id, ip, details, prev_hash, entry_hash)` append-only chain

## Database-enforced invariants
1. `artifacts.job_id`, `raw_output_id`, `tool_id` NOT NULL; ingest rejects synthetic rows outside test mode.
2. Custody and audit tables reject UPDATE/DELETE; chain verification routine detects any break.
3. Accepted finding without evidence rows is rejected.
4. Derived evidence lineage columns are all-or-nothing.
