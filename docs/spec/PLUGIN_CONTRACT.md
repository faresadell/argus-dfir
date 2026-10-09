# Analyzer Plugin Contract (v1 draft)

## Manifest (validated by `schemas/plugin/manifest.schema.json` at registration)
```
id, version, license
tool: {name, version, binary_sha256}
runtime_class: linux | dotnet | heavy | static-only
accepts: [{evidence_kind, signatures, min_size, max_size}]
assets_required: [{kind, name, version, sha256}]
resources: {cpu, memory_mb, wall_seconds, scratch_mb, output_mb}
emits: [{artifact_type, schema_ref, schema_version}]
declared_support: {supported[], partial[], unsupported[]}   # informational only
tests_required: [fixture ids]
```
A plugin is not activated unless every id in `tests_required` exists and has a passing recorded run.
`declared_support` never appears in the UI; only the Capability Registry does.

## Lifecycle
1. `probe(evidence_ref) -> applicable | not_applicable | maybe, reason`
2. `run(context) -> stream of records` (NDJSON, one record per line, never held fully in memory)
3. `finish() -> {status, coverage}`

status: `succeeded | partial | failed | unsupported`.
coverage (required): `records_seen, records_parsed, records_failed, unreadable_ranges[]`.
A result with no coverage block is rejected. An empty result with status `succeeded` and no coverage is rejected.

## Artifact envelope
```
artifact_id (deterministic), type, schema_version
evidence_id, derived_path
location {kind: offset | record_id | path | packet_no | pid, value}
job_id, tool {name, version}, parser_version, raw_output_ref
fields {...}            validated against the artifact schema
times [{field, ts_original, tz, ts_utc, reliability}]
entity_hints []
quality {parse_status, warnings []}
```

## Ingest rules (enforced by the validator, not by plugin goodwill)
- `job_id` must reference a real job in state `running` for this evidence.
- `raw_output_ref` must exist and its hash must match.
- Schema validation failure rejects the record and counts in coverage as failed.
- Records marked `synthetic` are rejected unless the platform runs in test mode.

## Plugin Test Kit (packages/plugin_sdk)
Runs a plugin against its declared fixtures, checks manifest validity, schema conformance,
coverage presence, resource limits, hostile-input handling, and parity with the reference tool
output where defined. Passing results feed the Capability Registry.
