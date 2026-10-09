# Project Status (honest ledger)

Updated: 2026-10-09

## Implemented and tested
Branch `feature/evidence-ingest-integrity` (not merged to master). Spec: docs/spec/EVIDENCE_INGEST.md.
- Hash chain and streaming hash primitives (unit tests, 11).
- Evidence ingest + integrity vertical slice (stdlib only, SQLite DEV-ONLY persistence):
  cases, streaming ingest with SHA-256/SHA-1/MD5, read-only storage, declared-hash check, size quota,
  custody chain, audit chain, integrity checks with sticky quarantine, fail-closed `open_for_analysis`,
  external anchor log against tail truncation, CLI (`python -m argus_core.cli`).
- Tests (all run with `scripts/run_tests.sh`): unit 11, integration 23, security 9, e2e 2 = 45 passed (2026-10-09).
  Mutation check: breaking the hash comparison made 3 integration tests fail, so they do detect it.
- Bug found and fixed by tests: opening a FIFO as evidence source blocked forever; now rejected (O_NONBLOCK + regular-file check).

## Not implemented yet (do not assume)
Authentication/RBAC, PostgreSQL backend, resumable upload sessions, derived-evidence creation, web API/UI,
job queue, sandbox, plugin SDK/test kit, Capability Registry generator, all 21 forensic modules, reporting.
All 21 modules: NOT STARTED.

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

- Available in this environment: Python 3.13 stdlib, sqlite3, pydantic, jsonschema, PostgreSQL 16 server binaries.
  Not available: fastapi, sqlalchemy, alembic, psycopg, pytest. Docker daemon not running.

## Module release gates (21)
All modules: NOT STARTED. None may be marked Supported or Partial until a test proves it.
