#!/bin/sh
# Creates deploy/docker/secrets/* with random values (owner-only, 0600) if they do not exist. Prints file names, never values.
# Read the first administrator's password with:  cat deploy/docker/secrets/admin_password   (then change it in the console).
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)/secrets"
umask 077
mkdir -p "$DIR"
for n in db_owner_password db_api_password db_worker_password db_runner_password admin_password runner_password; do
  if [ ! -s "$DIR/$n" ]; then
    # 32 url-safe characters; the admin password is made to satisfy the policy (mixed classes).
    v="$(head -c 48 /dev/urandom | base64 | tr -d '\n/+=' | cut -c1-32)"
    case "$n" in admin_password|runner_password) v="Argus-${v}-9!" ;; esac
    printf '%s\n' "$v" > "$DIR/$n"
    echo "created $DIR/$n"
  fi
done
