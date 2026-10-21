"""PostgreSQL repository (psycopg 3).

VERIFICATION STATUS (see docs/spec/POSTGRES.md):
  * The SQL schema, triggers and grants it relies on ARE tested against a real PostgreSQL 16 server
    (tests/integration/test_postgres_migrations.py).
  * This Python class has NOT been executed against a real server in the environment where it was written,
    because the psycopg driver could not be installed there. Its control flow (lock order, rollback,
    schema check) is unit-tested with a recording fake connection, which proves nothing about driver
    behaviour. The contract tests in tests/integration/test_postgres_repository.py run it for real as soon
    as psycopg and a server are available (they fail rather than skip when ARGUS_REQUIRE_POSTGRES=1).

Design:
  * The application never runs DDL. At start-up it verifies that the database schema is exactly the set of
    migrations shipped with this build (same versions, same sha256) and refuses to start otherwise.
  * Statements use `?` placeholders translated to `%s`; values are always bound parameters.
  * Each write is one explicit transaction (autocommit connection + BEGIN/COMMIT/ROLLBACK).
  * Appends to a hash chain take a transaction-scoped advisory lock first, so concurrent writers serialize
    and read the true last entry. The database additionally rejects gaps/forks (link guard triggers).
  * One short-lived connection per operation (simple and safe; add psycopg_pool later if profiling needs it).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable, Optional

from .errors import ConfigError, SchemaError
from .repository_sql import SqlRepositoryBase

MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations" / "postgres"


def shipped_migrations(directory: Path = MIGRATIONS_DIR) -> dict[int, str]:
    out: dict[int, str] = {}
    for f in sorted(directory.glob("[0-9][0-9][0-9][0-9]_*.sql")):
        out[int(f.name.split("_", 1)[0])] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


class PostgresRepository(SqlRepositoryBase):
    def __init__(self, dsn: Optional[str] = None, *, connect: Optional[Callable[[], Any]] = None,
                 verify_schema: bool = True, migrations_dir: Path = MIGRATIONS_DIR) -> None:
        if connect is None:
            if not dsn:
                raise ConfigError("a PostgreSQL DSN is required")
            try:
                import psycopg  # noqa: PLC0415 - optional dependency, imported lazily on purpose
            except ImportError as e:
                raise ConfigError("the PostgreSQL backend needs psycopg: pip install -r requirements/postgres.txt") from e

            def connect() -> Any:
                return psycopg.connect(dsn, autocommit=True)

        self._connect_fn = connect
        self._migrations_dir = migrations_dir
        if verify_schema:
            self._verify_schema()

    def __repr__(self) -> str:  # never expose the DSN
        return "PostgresRepository()"

    # ---- dialect hooks ---------------------------------------------------------------
    def _connect(self) -> Any:
        return self._connect_fn()

    def _begin_sql(self) -> str:
        return "BEGIN"

    def _q(self, sql: str) -> str:
        return sql.replace("?", "%s")

    def _json_text(self, column: str, key: str) -> str:
        return f"({column}::json->>'{key}')"

    def _bin(self, expr: str) -> str:
        return f'{expr} COLLATE "C"'

    def _lock_custody(self, conn: Any, evidence_id: str) -> None:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"argus:custody:{evidence_id}",))

    def _lock_audit(self, conn: Any) -> None:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("argus:audit",))

    def _lock_jobs(self, conn: Any) -> None:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("argus:jobs",))

    def _lock_graph(self, conn: Any) -> None:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("argus:graph",))

    # ---- fail-closed schema check -------------------------------------------------------
    def _verify_schema(self) -> None:
        expected = shipped_migrations(self._migrations_dir)
        if not expected:
            raise SchemaError(f"no migrations shipped in {self._migrations_dir}")
        conn = self._connect()
        try:
            try:
                rows = conn.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()
            except Exception as e:  # noqa: BLE001 - table missing, no privilege, connection trouble
                raise SchemaError("cannot read schema_migrations; run scripts/pg_migrate.sh "
                                  f"({type(e).__name__})") from e
        finally:
            conn.close()
        actual = {int(v): c for v, c in rows}
        if actual != expected:
            missing = sorted(set(expected) - set(actual))
            unknown = sorted(set(actual) - set(expected))
            changed = sorted(v for v in set(expected) & set(actual) if expected[v] != actual[v])
            raise SchemaError(f"database schema does not match this build: missing={missing} "
                              f"unknown={unknown} checksum_changed={changed}. Run scripts/pg_migrate.sh "
                              "or deploy the matching application version.")
