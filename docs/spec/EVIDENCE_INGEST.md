# Evidence Ingest and Integrity Workflow (implemented slice)

Code: `packages/core/argus_core/` (`service.py`, `store.py`, `repository.py`, `anchors.py`, `cli.py`).
Tests: `tests/integration`, `tests/security`, `tests/e2e` (run `scripts/run_tests.sh`).

## Flow
1. `create_case(principal, name)` writes the case and an audit entry.
2. `ingest(principal, case, source, ...)`
   - opens the source read-only, `O_NOFOLLOW | O_NONBLOCK`, accepts regular files only;
   - streams in chunks into `store/incoming/*.part`, computing SHA-256/SHA-1/MD5 on the fly and enforcing a
     size ceiling (default 64 GiB, fail-closed, overridable per call);
   - rejects if `declared_sha256` / `declared_size` differ from the computed values (nothing stored, rejection audited);
   - fsyncs, atomically renames to `store/evidence/<uuid>/original`, sets file 0444 and directory 0555;
   - re-reads the stored copy and compares hashes before registering (catches storage faults);
   - in one DB transaction inserts the evidence row, a custody event `uploaded` and an audit entry;
   - on any failure after commit, the stored object is removed (it was never registered).
3. `verify(principal, evidence_id, context)` re-hashes the stored file, records an `integrity_checks` row and a custody
   event (`verified` or `integrity_failure`). `mismatch` or `missing` quarantines the item (sticky: the DB trigger
   forbids returning to `available`).
4. `open_for_analysis(principal, evidence_id, purpose)` is the fail-closed gate analyzers must use: it verifies first and
   raises unless the result is `match` and the state is `available`. Granted and denied attempts are audited.
5. `verify_custody_chain` / `verify_audit_chain` recompute every hash and compare against external anchors.

## Integrity controls and where they are enforced
| Control | Enforced by |
|---|---|
| custody, audit and integrity-check tables are append-only | DB triggers (tested) |
| evidence hash/size/path/uploader immutable; quarantine sticky; no deletes | DB triggers (tested) |
| derived-evidence lineage columns all-or-nothing | DB CHECK constraint (tested; derivation not implemented yet) |
| tail truncation / wholesale chain rewrite | external anchor log, fail-closed if missing or corrupt (tested) |
| user filenames never used as storage paths | `EvidenceStore.commit` uses UUID paths only (tested) |

## Known limitations (not hidden)
- **Persistence:** SQLite is development-only. A PostgreSQL schema, migrations and grants exist and are verified on a real server;
  the `PostgresRepository` Python class is not yet exercised with a real driver. See docs/spec/POSTGRES.md.
- File permissions do not stop root. Real protection is hash re-verification plus (production) object-lock storage.
- Anchors protect only if stored on separate, write-once or remote media. Anyone who can rewrite both the database and
  the anchor file can forge history. Deployment must place `anchors/` outside the application's write reach.
- A crash between DB commit and anchor write leaves the newest entry unanchored (reported as a note, not a failure);
  a chain with a single unanchored entry is reported as failed (fail-closed).
- Authentication is NOT implemented (Phase 2 added the principal and RBAC layer only; see docs/spec/AUTH_RBAC.md). Service methods take a `Principal`,
  not an `actor` string. Do not expose this service on a network until real authentication exists.
- Uploads are single-pass streams; resumable multi-part upload sessions are not implemented.
- No sandboxing, no job queue, no analyzers, no reports, no web API/UI. Nothing here parses evidence content.
- Tests use synthetic data only (`tests/support.py`, marked `ARGUS-SYNTHETIC-TEST-DATA`).
- Concurrency tested with threads on one SQLite file only.
