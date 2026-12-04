#!/bin/bash
# One-shot (postgres image): apply migrations as the schema owner, then the group roles, grants and the two LOGIN roles.
# Passwords come from files and are passed to psql through \set + backticks, never on a command line.
set -euo pipefail
export PGHOST=db PGDATABASE=argus PGUSER=argus_owner PGPASSFILE=/tmp/pgpass PGSSLMODE=verify-full PGSSLROOTCERT=/run/argus-tls/ca.crt
umask 077
printf 'db:5432:argus:argus_owner:%s\n' "$(cat /run/argus-secrets/db_owner_password)" > /tmp/pgpass
for i in $(seq 1 60); do pg_isready -q && break; sleep 1; done
/opt/argus/scripts/pg_migrate.sh
psql -X -q -v ON_ERROR_STOP=1 -f /opt/argus/deploy/postgres/roles.sql \
     -f /opt/argus/deploy/postgres/grants_api.sql -f /opt/argus/deploy/postgres/grants_worker.sql \
     -f /opt/argus/deploy/postgres/grants_runner.sql
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
\set api_pw `cat /run/argus-secrets/db_api_password`
\set wk_pw `cat /run/argus-secrets/db_worker_password`
\set rn_pw `cat /run/argus-secrets/db_runner_password`
SELECT format('CREATE ROLE argus_api_svc LOGIN IN ROLE argus_api PASSWORD %L', :'api_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='argus_api_svc') \gexec
SELECT format('CREATE ROLE argus_worker_svc LOGIN IN ROLE argus_worker PASSWORD %L', :'wk_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='argus_worker_svc') \gexec
SELECT format('CREATE ROLE argus_runner_svc LOGIN IN ROLE argus_worker, argus_runner PASSWORD %L', :'rn_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='argus_runner_svc') \gexec
SELECT format('ALTER ROLE argus_api_svc PASSWORD %L', :'api_pw') \gexec
SELECT format('ALTER ROLE argus_runner_svc PASSWORD %L', :'rn_pw') \gexec
SELECT format('ALTER ROLE argus_worker_svc PASSWORD %L', :'wk_pw') \gexec
SQL
rm -f /tmp/pgpass
echo "init-db: migrations, roles and grants applied"
