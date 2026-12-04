-- Group roles for least-privilege separation (Phase 7). Run once by an administrator, AFTER migrations:
--
--   psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/roles.sql
--   psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/grants_api.sql
--   psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/grants_worker.sql
--
-- The LOGIN roles are created by the operator, with passwords from the secret store (never in git), and made members of
-- exactly ONE group each:
--
--   CREATE ROLE argus_api_login    LOGIN PASSWORD '<secret>' NOSUPERUSER NOCREATEDB NOCREATEROLE IN ROLE argus_api;
--   CREATE ROLE argus_worker_login LOGIN PASSWORD '<secret>' NOSUPERUSER NOCREATEDB NOCREATEROLE IN ROLE argus_worker;
--
-- Migration 0005 keys its role rules on these two group role names: do not rename them and never make one login role a member of both.
-- Neither group may own any table (ownership allows DISABLE TRIGGER).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_api') THEN
    CREATE ROLE argus_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker') THEN
    CREATE ROLE argus_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
$$;

-- Engine runner (Phase 24). Its LOGIN role is a member of argus_worker (leases requests, moves tasks, appends events) AND argus_runner
-- (only what its own password login and session handling need; grants_runner.sql). It never gets argus_api.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_runner') THEN
    CREATE ROLE argus_runner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
$$;
--   CREATE ROLE argus_runner_login LOGIN PASSWORD '<secret>' NOSUPERUSER NOCREATEDB NOCREATEROLE IN ROLE argus_worker, argus_runner;
