# PostgreSQL backend: setup, migrations, verification status

## What is verified and what is not (read this first)

| Component | Status | Evidence |
|---|---|---|
| `migrations/postgres/0001_initial.sql` (tables, checks, indexes, append-only and TRUNCATE protection, immutable evidence metadata, sticky quarantine, chain-linkage guards) | **Verified on real PostgreSQL 16.15** | `tests/integration/test_postgres_migrations.py`, 21 tests via psql. Mutation checks: weakening three protections made 5 tests fail |
| `scripts/pg_migrate.sh` (ordered, transactional, sha256 drift detection, rollback on failure) | **Verified on real PostgreSQL 16.15** | same file, `MigrationRunnerTests` |
| `deploy/postgres/{roles,grants_api,grants_worker}.sql` (separate least-privilege API and worker roles) + migration `0005` job guards | **Verified on real PostgreSQL 16.15** | `tests/integration/test_postgres_roles.py` (privilege matrix, negative tests, superuser bypass noted), `tests/worker/test_worker_postgres_split_roles.py` (full lifecycle suite split across the two roles), `tests/api/test_api_postgres_split_roles.py` (real HTTP) |
| Every SQL statement `PostgresRepository` emits | **Verified to PREPARE on real PostgreSQL** (syntax, names, typing; not executed) | `StatementsPrepareOnRealServer`; a renamed column makes it fail |
| `PostgresRepository` Python class run through psycopg | **Verified on real PostgreSQL 16.15 through psycopg 3.3.6** (pure-Python implementation over system libpq 16.0.15; see "Driver provenance") | `PostgresContractTests` (39 contract tests incl. the whole job queue), `tests/worker/test_worker_postgres.py` (50 worker-lifecycle tests on PostgreSQL), `tests/worker/test_postgres_queue.py` (advisory lock, separate OS processes, SIGKILL, connection loss). Mutation check: removing the advisory lock makes 9 tests fail, including cross-process exclusivity |
| Control flow (advisory-lock order, rollback, schema gate) | Unit-tested with a recording fake, **and** exercised against the real server/driver (above) | the fake proves intent; the real tests prove behaviour |
| Docker Compose deployment | **Not provided / not tested** (no Docker daemon available) | |
| `requirements/postgres.txt` pin (`psycopg==3.3.6`) | Version pin matches what was tested; **the pip/PyPI install path and the `[binary]` (bundled libpq) implementation were NOT exercised** (PyPI is blocked here) | see "Driver provenance" |

## Driver provenance (how the driver was obtained here)
PyPI is denied by the sandbox egress policy (HTTP 403 on CONNECT), so it was not used. The official source repository
`https://github.com/psycopg/psycopg` was cloned at tag `3.3.6` (commit `a67654d1e7afbf9b3a619557838f62de1c790e7c`, a checkout outside this repository;
`psycopg/` package directory, LGPL-3.0 per its `LICENSE.txt`) and put on `sys.path` by `tests/support.py` only when `import psycopg` fails
(`ARGUS_PSYCOPG_PATH` overrides the location). Implementation in use: `psycopg.pq.__impl__ == "python"` over `libpq.so.5` 16.0.15, server PostgreSQL 16.15.
No tarball hash from an index was verified; the git commit id above is the pin. A deployment should install with `pip install --require-hashes`
from a reviewed lock file and re-run the PostgreSQL suites with that exact build.

Do not treat the PostgreSQL backend as production-ready until the manual items at the end of this file are done.

## Components
- `argus_core/repository_api.py`: `EvidenceRepository` protocol the service depends on.
- `argus_core/repository_sql.py`: backend-independent logic (chain hashing in Python, parameterized SQL, explicit transactions).
- `argus_core/repository.py`: `SqliteRepository` (development and tests only).
- `argus_core/repository_pg.py`: `PostgresRepository`.
- `packages/core/migrations/postgres/NNNN_name.sql`: versioned migrations. Never edit an applied file; add the next number.

## Setup
1. Install PostgreSQL 14+ (tested on 16) and the driver: `pip install -r requirements/postgres.txt`.
2. Create the database and the owner role. Passwords come from your secret manager, never from this repository:
   ```
   CREATE ROLE argus_owner LOGIN PASSWORD '<secret>' NOSUPERUSER;      -- owns schema, runs migrations
   CREATE DATABASE argus OWNER argus_owner;
   ```
3. Migrate as the owner (libpq environment, no secrets on the command line):
   ```
   export PGHOST=db.internal.example PGPORT=5432 PGDATABASE=argus PGUSER=argus_owner PGSSLMODE=verify-full
   # password via PGPASSFILE (~/.pgpass, mode 0600) or your secret mechanism
   scripts/pg_migrate.sh
   ```
4. Create the group roles and grants (as the owner or an admin), then one LOGIN role per service, each a member of exactly ONE group (commands are in the header of `roles.sql`):
   `psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/roles.sql -f deploy/postgres/grants_api.sql -f deploy/postgres/grants_worker.sql`
   The API connects as a member of `argus_api`; the worker as a member of `argus_worker`. Never combine them, never let either own a table. Residuals: both roles can append audit/custody rows (bounded by hash-chain linkage), and the table owner or a superuser can disable triggers.
5. Configure the service (see `.env.example`):
   ```
   ARGUS_ENV=production
   ARGUS_DB_BACKEND=postgres
   ARGUS_DATA_DIR=/var/lib/argus
   ARGUS_DATABASE_URL_FILE=/run/secrets/argus_database_url   # postgresql://argus_app@host:5432/argus?sslmode=verify-full
   ```
   In production the config loader refuses SQLite and refuses TCP URLs without `sslmode` in `require|verify-ca|verify-full`.

## Migration procedure
- Run `scripts/pg_migrate.sh` from exactly one process at a time (no cross-process lock yet).
- Each file runs in its own transaction and is recorded in `schema_migrations` with its sha256.
- Exit codes: 0 ok, 3 an applied file changed (stop and investigate, do not "fix" by editing the table), 4 no migrations found, other = SQL failure (rolled back).
- The application never runs DDL. At start-up `PostgresRepository` compares `schema_migrations` with the migrations shipped in
  that build (versions and checksums) and raises `SchemaError` on any difference, including a database that is *newer* than the code.
- Deploy order: migrate first, then start the new application version. Rolling back the application against a newer schema is refused by design.
- Releasing a quarantined item is deliberately impossible through SQL (trigger). It requires a reviewed, audited migration or a new evidence record.

## Running the real-server tests
- Local temporary cluster (default when PostgreSQL 16 server binaries exist; as root it drops to the `postgres` OS user):
  `scripts/run_tests.sh`
- External throwaway server: `ARGUS_TEST_PG_HOST=... PGUSER=... PGPASSWORD=... scripts/run_tests.sh` (creates/drops `argus_t_*` databases only)
- CI: set `ARGUS_REQUIRE_POSTGRES=1` so a missing server or driver fails the build instead of skipping.

## Security properties and limits
- Parameterized queries only; values are never interpolated into SQL text. Table/column names are constants.
- Append-only (`custody_events`, `audit_log`, `integrity_checks`) and no-delete (`evidence_items`) are enforced by triggers, including `TRUNCATE`.
- `argus_app` has no UPDATE/DELETE/TRUNCATE on history, can update only `evidence_items.state`, owns nothing, and cannot DISABLE triggers (tested).
- **A table owner or superuser can disable the triggers** (asserted in `test_known_limitation_owner_can_disable_triggers`). The database alone is not an
  independent trust boundary; external anchors (Phase 3) are the detector for a privileged rewrite.
- Timestamps and JSON are `text` by design so the hash chain commits to exact strings.
- One connection per operation; no pooling, TLS or password handling beyond what libpq/psycopg provide.

## Manual steps still required before relying on this backend
1. Install psycopg (hash-pinned) and run `ARGUS_REQUIRE_POSTGRES=1 scripts/run_tests.sh` against YOUR server build (TLS, roles) until the PostgreSQL suites pass.
2. Create real roles/passwords with your secret manager; confirm the API and worker logins are not the owner (`\dt+`) and the role tests pass against your database.
3. Provide TLS on the server and use `sslmode=verify-full` with a trusted CA.
4. Decide backup/PITR policy (not in this repository).
5. Review licenses of PostgreSQL and psycopg (see docs/LICENSE_MATRIX.md).

## Migration 0006 - evidence graph (Phase 8)
Adds the graph tables, append-only triggers, composite `(id, case_id)` foreign keys, artifact/source guard triggers and the
one-succeeded-run-per-request index; adds `UNIQUE (id, case_id)` to `evidence_items`, `analysis_runs`, `observations`.
Grants: `deploy/postgres/grants_api.sql` (SELECT graph tables, INSERT `graph_requests`) and `grants_worker.sql` (INSERT result
tables, SELECT `observations`, `graph_requests`). Verified on real PostgreSQL 16 (`tests/graph/test_graph_postgres.py`,
`tests/integration/test_postgres_migrations.py`). See docs/spec/GRAPH.md.


## Migration 0007 - graph integrity (Phase 9)
`argus_relationship_needs_support()` + DEFERRABLE INITIALLY DEFERRED constraint trigger `relationships_need_support` (a relationship must have a `relationship_support` row by COMMIT); `graph_runs.seq bigint` (backfilled by `(finished_at, id)` with the append-only trigger lifted only for that one-time backfill, then NOT NULL and UNIQUE). Pre-existing relationships are not revalidated. Superuser/table owner can disable the trigger; application roles cannot. Tests: `tests/graph/test_graph_postgres.py` (`DatabaseEnforcement`, `Concurrency`), `tests/integration/test_postgres_migrations.py`, `test_postgres_migration_0006_upgrade.py` (upgrade from a 0006 schema).
