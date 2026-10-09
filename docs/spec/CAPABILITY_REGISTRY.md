# Capability Registry Specification

## Purpose
Single source of truth for what ARGUS supports. Generated from CI test results; never hand-edited.

## Record
```
capability_id            e.g. memory.windows.pslist
module                   one of the 21 modules
subject                  format, artifact type or feature
status                   supported | partial | unsupported
limitations []           precise text, required for partial and unsupported
evidence_of_support []   [{test_id, run_id, tool_version, fixture_id, result, at}]
last_verified_at
```

## Rules
1. `supported` requires at least one passing parity test, one ground-truth test and one hostile-input test
   for that subject, all recorded against the current tool version.
2. `partial` requires the same plus a non-empty limitations list.
3. Any tool or plugin version change resets affected records to `unverified` until tests re-run.
4. Status with no linked passing run is invalid and rejected by the generator.
5. UI support pages, API `/capabilities` and report limitation sections read only from this registry.

## Release gate
The release build fails if any of the 21 modules has no registry entries, or any entry is `unverified`.
