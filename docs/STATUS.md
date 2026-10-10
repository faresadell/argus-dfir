# Project Status (honest ledger)

Updated: 2026-10-10

## Implemented and tested
Branch `feature/evidence-ingest-integrity` (not merged to master). Specs: docs/spec/EVIDENCE_INGEST.md, docs/spec/POSTGRES.md.
- Hash chain and streaming hash primitives.
- Evidence ingest + integrity slice: streaming SHA-256/SHA-1/MD5, read-only storage, declared-hash check, size quota,
  custody and audit chains, sticky quarantine, fail-closed `open_for_analysis`, local anchor log, CLI.
- Phase 1 (database abstraction + PostgreSQL):
  - `EvidenceRepository` protocol; service depends on it; shared backend-independent SQL logic; SQLite kept for dev/tests.
  - Environment configuration (`Config.from_env`), fail-closed in production (no SQLite, TLS required for TCP Postgres URLs).
  - PostgreSQL migration `0001_initial.sql`, `scripts/pg_migrate.sh` (checksum-pinned, transactional), `deploy/postgres/grants.sql`.
    **Verified on a real PostgreSQL 16.15 server** (21 tests via psql) plus PREPARE of every statement the repository emits.
  - `PostgresRepository` Python class: written, **NOT exercised with a real driver** (psycopg not installable here).
    Its 12 contract tests are reported as SKIPPED (or fail under ARGUS_REQUIRE_POSTGRES=1).
- Phase 2 (authorization layer only): `Principal`, deny-by-default RBAC (admin/examiner), audit actor derived from the principal, denials audited,
  revocable principals, dev-only identity source refused in production, CLI `--as` replaces `--actor`. **Authentication itself is NOT implemented**
  (no password/session/token code; no maintained library available). No network surface. See docs/spec/AUTH_RBAC.md.
- Phase 1 is NOT marked production-ready: see "Manual steps" in docs/spec/POSTGRES.md.
- Tests: run `scripts/run_tests.sh`; results are recorded in the latest commit/report, skipped tests are listed by the runner.

## Not implemented yet (do not assume)
Real authentication, case-level membership, user/role management (Phase 2 delivered only the principal + RBAC layer), Phase 3 independent anchors (anchor log is a local file,
not an independent boundary), Phase 4 sandboxed analyzers, resumable upload sessions, derived-evidence creation,
web API/UI, job queue, plugin SDK/test kit, Capability Registry generator, reporting.
All 21 forensic modules: NOT STARTED.

## Written, not yet executed
- Repository skeleton, ADRs, threat model, license matrix, data model, plugin contract and
  capability registry specifications (documents only; they describe intent, not working code).

## Blockers found in the build environment
- PyPI is blocked by the session egress policy (HTTP 403 on CONNECT to pypi.org:443), so Python
  dependencies (FastAPI, SQLAlchemy, Alembic, pytest, ...) cannot be installed here.
- The Docker daemon is not running in this environment (client only), so Docker Compose
  cannot be exercised here.
- PostgreSQL 16.15 server binaries are present and used by the tests (temporary cluster as the `postgres` OS user).
- psycopg could not be installed (PyPI and apt do not provide it), so PostgresRepository is unexercised.

- Available in this environment: Python 3.13 stdlib, sqlite3, pydantic, jsonschema, PostgreSQL 16 server binaries.
  Not available: fastapi, sqlalchemy, alembic, psycopg, pytest. Docker daemon not running.

## Module release gates (21)
All modules: NOT STARTED. None may be marked Supported or Partial until a test proves it.
