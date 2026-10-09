# Project Status (honest ledger)

Updated: 2026-10-09

## Implemented and tested
- `packages/core/argus_core/hashchain.py`: append-only hash chain (audit/custody primitive).
- `packages/core/argus_core/streamhash.py`: streaming SHA-256/SHA-1/MD5, chunked, resumable-friendly.
- Tests: `tests/unit/test_integrity_core.py`, 11 tests, run with
  `python3 -I -m unittest discover -s tests/unit -p "test_*.py"`: 11 passed (2026-10-09).
- Known limitation proven by test: tail truncation of a chain is not detectable by the chain alone;
  the platform must keep an external anchor (latest seq/hash). Not yet implemented.
- These are primitives only. They are not yet wired to a database, API or upload flow.

## Written, not yet executed
- Repository skeleton, ADRs, threat model, license matrix, data model, plugin contract and
  capability registry specifications (documents only; they describe intent, not working code).

## Blockers found in the build environment
- PyPI is blocked by the session egress policy (HTTP 403 on CONNECT to pypi.org:443), so Python
  dependencies (FastAPI, SQLAlchemy, Alembic, pytest, ...) cannot be installed here.
- The Docker daemon is not running in this environment (client only), so Docker Compose
  cannot be exercised here.
- PostgreSQL 16 server binaries are present locally (initdb, pg_ctl, postgres), so a real
  database can be started for tests once Python dependencies are available.

## Module release gates (21)
All modules: NOT STARTED. None may be marked Supported or Partial until a test proves it.
