"""Helpers for tests that need a REAL PostgreSQL server.

Two modes:
  * external: set ARGUS_TEST_PG_HOST (and PGPORT/PGUSER/PGPASSWORD/PGSSLMODE as usual). The tests only
    create and drop databases named argus_t_*; use a throwaway server.
  * temporary cluster: if PostgreSQL 16 server binaries are installed, a private cluster is created in a
    temp dir (as the `postgres` OS user when running as root), listening on a unix socket only.

If neither is possible the tests are SKIPPED with an explicit reason, or FAIL when
ARGUS_REQUIRE_POSTGRES=1 (use that in CI so a missing server can never look like a pass).
"""
from __future__ import annotations

import atexit
import glob
import os
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
MIGRATE = ROOT / "scripts" / "pg_migrate.sh"
MIGRATIONS = Path(os.environ.get("ARGUS_MIGRATIONS_DIR") or ROOT / "packages" / "core" / "migrations" / "postgres")
DEPLOY = ROOT / "deploy" / "postgres"
ROLES_SQL = DEPLOY / "roles.sql"
GRANTS_API = DEPLOY / "grants_api.sql"
GRANTS_WORKER = DEPLOY / "grants_worker.sql"
GRANTS_RUNNER = DEPLOY / "grants_runner.sql"


class PgUnavailable(Exception):
    pass


def skip_or_fail(reason: str):
    if os.environ.get("ARGUS_REQUIRE_POSTGRES") == "1":
        raise AssertionError(f"ARGUS_REQUIRE_POSTGRES=1 but PostgreSQL is unavailable: {reason}")
    raise unittest.SkipTest(f"PostgreSQL integration NOT RUN: {reason}")


def _find_bindir() -> Optional[str]:
    for d in sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True):
        if all(os.path.exists(os.path.join(d, b)) for b in ("initdb", "pg_ctl", "postgres")):
            return d
    return None


class PgCluster:
    def __init__(self) -> None:
        self.external = bool(os.environ.get("ARGUS_TEST_PG_HOST"))
        self.tmp: Optional[Path] = None
        if self.external:
            self.host = os.environ["ARGUS_TEST_PG_HOST"]
            self.user = os.environ.get("PGUSER", "postgres")
        else:
            self._start_temp()

    # ---- temp cluster ----------------------------------------------------------------
    def _as_pg(self, argv: list[str]) -> list[str]:
        if os.geteuid() == 0:
            if not shutil.which("runuser"):
                raise PgUnavailable("running as root but `runuser` is missing; cannot drop to the postgres user")
            return ["runuser", "-u", "postgres", "--", *argv]
        return argv

    def _start_temp(self) -> None:
        if not shutil.which("psql"):
            raise PgUnavailable("psql client not installed")
        bindir = _find_bindir()
        if bindir is None:
            raise PgUnavailable("no PostgreSQL server binaries under /usr/lib/postgresql/*/bin")
        self.tmp = Path(tempfile.mkdtemp(prefix="argpg", dir="/tmp"))  # short path: unix socket limit
        os.chmod(self.tmp, 0o755)
        if os.geteuid() == 0:
            shutil.chown(self.tmp, "postgres", "postgres")
        self.host = str(self.tmp / "sock")
        self.user = "postgres"
        os.mkdir(self.host)
        if os.geteuid() == 0:
            shutil.chown(self.host, "postgres", "postgres")
        init = subprocess.run(self._as_pg([f"{bindir}/initdb", "-D", str(self.tmp / "data"), "-A", "trust",
                                           "-U", "postgres", "--locale=C", "-E", "UTF8"]),
                              capture_output=True, text=True)
        if init.returncode != 0:
            self.stop()
            raise PgUnavailable(f"initdb failed: {init.stderr.strip()[:300]}")
        opts = f"-c listen_addresses='' -c unix_socket_directories={self.host} -c fsync=off -c synchronous_commit=off"
        start = subprocess.run(self._as_pg([f"{bindir}/pg_ctl", "-D", str(self.tmp / "data"), "-o", opts, "-w",
                                            "-l", str(self.tmp / "server.log"), "start"]),
                               capture_output=True, text=True)
        if start.returncode != 0:
            self.stop()
            raise PgUnavailable(f"pg_ctl start failed: {start.stderr.strip()[:300]}")
        self.bindir = bindir

    def _ctl(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(self._as_pg([f"{self.bindir}/pg_ctl", "-D", str(self.tmp / "data"), *args]), capture_output=True, text=True)

    def outage_begin(self) -> None:
        """Real outage of the temp server (clean `fast` shutdown so no data is lost); only for temp clusters."""
        if self.external or self.tmp is None:
            raise PgUnavailable("outage tests need the temporary cluster")
        r = self._ctl("-m", "fast", "-w", "stop")
        assert r.returncode == 0, r.stderr

    def outage_end(self) -> None:
        opts = f"-c listen_addresses='' -c unix_socket_directories={self.host} -c fsync=off -c synchronous_commit=off"
        r = self._ctl("-o", opts, "-w", "-l", str(self.tmp / "server.log"), "start")
        assert r.returncode == 0, r.stderr

    def stop(self) -> None:
        if self.tmp is not None:
            bindir = getattr(self, "bindir", None)
            if bindir:
                subprocess.run(self._as_pg([f"{bindir}/pg_ctl", "-D", str(self.tmp / "data"), "-m", "immediate",
                                            "stop"]), capture_output=True)
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None

    # ---- usage ---------------------------------------------------------------------------
    def env(self, db: str) -> dict:
        e = {**os.environ, "PGHOST": self.host, "PGUSER": self.user, "PGDATABASE": db}
        e.pop("PGPASSFILE", None) if not self.external else None
        return e

    def psql(self, db: str, sql: str, *, role: Optional[str] = None, variables: Optional[dict] = None,
             file: Optional[Path] = None) -> subprocess.CompletedProcess:
        cmd = ["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"]
        for k, v in (variables or {}).items():
            cmd += ["-v", f"{k}={v}"]
        if file is not None:
            cmd += ["-f", str(file)]
            return subprocess.run(cmd, capture_output=True, text=True, env=self.env(db))
        script = (f"SET ROLE {role};\n" if role else "") + sql
        return subprocess.run(cmd, input=script, capture_output=True, text=True, env=self.env(db))

    def create_db(self) -> str:
        name = f"argus_t_{uuid.uuid4().hex[:12]}"
        r = self.psql("postgres", f'CREATE DATABASE "{name}"')
        if r.returncode != 0:
            raise PgUnavailable(f"cannot create database: {r.stderr.strip()[:300]}")
        return name

    def drop_db(self, name: str) -> None:
        self.psql("postgres", f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')

    def migrate(self, db: str, migrations_dir: Optional[Path] = None) -> subprocess.CompletedProcess:
        env = self.env(db)
        env["ARGUS_MIGRATIONS_DIR"] = str(migrations_dir or MIGRATIONS)
        return subprocess.run(["bash", str(MIGRATE)], capture_output=True, text=True, env=env)

    def dsn(self, db: str, user: Optional[str] = None) -> str:
        return f"postgresql:///{db}?host={self.host}&user={user or self.user}"

    # ---- least-privilege roles (deploy/postgres/roles.sql + grants_*.sql) -------------------------------------
    def apply_roles_and_grants(self, db: str) -> None:
        """Creates the group roles (cluster-wide, idempotent) and applies the grant files to `db`."""
        for f in (ROLES_SQL, GRANTS_API, GRANTS_WORKER, GRANTS_RUNNER):
            r = self.psql(db, "", file=f)
            if r.returncode != 0:
                raise PgUnavailable(f"{f.name} failed: {r.stderr.strip()[:300]}")

    def login_role(self, db: str, group: str) -> str:
        """A fresh LOGIN role that is a member of exactly one group role (trust authentication: no password in tests)."""
        name = f"argus_t_{group[6:]}_{uuid.uuid4().hex[:8]}"
        r = self.psql("postgres", f"CREATE ROLE {name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE IN ROLE {group}")
        if r.returncode != 0:
            raise PgUnavailable(f"cannot create role: {r.stderr.strip()[:300]}")
        return name

    def drop_login_role(self, db: str, name: str) -> None:
        self.psql(db, f"DROP OWNED BY {name}")
        self.psql("postgres", f"DROP ROLE IF EXISTS {name}")


_cluster: Optional[PgCluster] = None
_failure: Optional[str] = None


def get_cluster() -> PgCluster:
    """Returns the shared cluster, or raises SkipTest/AssertionError via skip_or_fail."""
    global _cluster, _failure
    if _cluster is None and _failure is None:
        try:
            _cluster = PgCluster()
            atexit.register(_cluster.stop)
        except PgUnavailable as e:
            _failure = str(e)
    if _cluster is None:
        skip_or_fail(_failure or "unknown")
    return _cluster  # type: ignore[return-value]
