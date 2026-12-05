#!/usr/bin/env bash
# Applies packages/core/migrations/postgres/NNNN_*.sql in order, each in its own transaction.
#
# Connection comes from the standard libpq environment (PGHOST, PGPORT, PGDATABASE, PGUSER,
# PGPASSFILE / PGPASSWORD, PGSSLMODE ...). Nothing secret is read from or stored in this repository.
# Run it as the schema owner / migration role, from ONE process at a time.
#
# Safety properties:
#  - a migration file is applied at most once; its sha256 is stored in schema_migrations
#  - if an already-applied file has changed, the run aborts (exit 3) instead of drifting silently
#  - if a migration fails, its transaction is rolled back and the run stops (non-zero exit)
#
# Override the directory with ARGUS_MIGRATIONS_DIR (used by tests).
set -euo pipefail

DIR="${ARGUS_MIGRATIONS_DIR:-$(cd "$(dirname "$0")/.." && pwd)/packages/core/migrations/postgres}"
PSQL=(psql -X -q -v ON_ERROR_STOP=1)

"${PSQL[@]}" -c "CREATE TABLE IF NOT EXISTS schema_migrations (
  version integer PRIMARY KEY,
  name text NOT NULL,
  checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}\$'),
  applied_at timestamptz NOT NULL DEFAULT now())"

shopt -s nullglob
files=("$DIR"/[0-9][0-9][0-9][0-9]_*.sql)
if [ "${#files[@]}" -eq 0 ]; then
  echo "no migrations found in $DIR" >&2
  exit 4
fi

for f in $(printf '%s\n' "${files[@]}" | sort); do
  base="$(basename "$f")"
  ver=$((10#${base%%_*}))
  sum="$(sha256sum "$f" | cut -d' ' -f1)"
  applied="$("${PSQL[@]}" -At -c "SELECT checksum FROM schema_migrations WHERE version = $ver")"
  if [ -n "$applied" ]; then
    if [ "$applied" != "$sum" ]; then
      echo "ERROR: $base was modified after it was applied (recorded $applied, now $sum)" >&2
      exit 3
    fi
    echo "skip   $base (already applied)"
    continue
  fi
  {
    echo "BEGIN;"
    cat "$f"
    echo
    echo "INSERT INTO schema_migrations (version, name, checksum) VALUES ($ver, '$base', '$sum');"
    echo "COMMIT;"
  } | "${PSQL[@]}"
  echo "apply  $base"
done
