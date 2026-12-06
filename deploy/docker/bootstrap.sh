#!/bin/sh
# One-shot: create the first administrator and the engine runner's service account, if they do not exist yet.
# Passwords are read from secret FILES (never argv/env). Safe to run on every `compose up`.
set -eu
CLI="python -m argus_core.cli"
SESSION="$(mktemp -d)/admin.session"
trap 'rm -rf "$(dirname "$SESSION")"' EXIT

out="$(ARGUS_PASSWORD_FILE=/run/argus-secrets/admin_password $CLI bootstrap-admin --username "${ARGUS_BOOTSTRAP_ADMIN:-admin}" 2>&1)" && {
  echo "bootstrap: administrator '${ARGUS_BOOTSTRAP_ADMIN:-admin}' created"; } || {
  case "$out" in
    *"bootstrap refused: users already exist"*) echo "bootstrap: accounts already exist; administrator not re-created" ;;
    *) echo "bootstrap: $out" >&2; exit 1 ;;
  esac; }

# The runner account (role "service": no case work, no licensed seat). Needs an administrator session to create it.
if ARGUS_SESSION_FILE="$SESSION" ARGUS_PASSWORD_FILE=/run/argus-secrets/admin_password \
     $CLI login --username "${ARGUS_BOOTSTRAP_ADMIN:-admin}" > /dev/null 2>&1; then
  if ARGUS_SESSION_FILE="$SESSION" $CLI users 2>/dev/null | grep -q "\"${ARGUS_RUNNER_USERNAME}\""; then
    echo "bootstrap: runner account '${ARGUS_RUNNER_USERNAME}' exists"
  else
    ARGUS_SESSION_FILE="$SESSION" ARGUS_PASSWORD_FILE=/run/argus-secrets/runner_password \
      $CLI user-create --username "$ARGUS_RUNNER_USERNAME" --role service > /dev/null
    echo "bootstrap: runner account '${ARGUS_RUNNER_USERNAME}' created"
  fi
  ARGUS_SESSION_FILE="$SESSION" $CLI logout > /dev/null 2>&1 || true
else
  echo "bootstrap: cannot log in as the bootstrap administrator (password changed since?); runner account not checked" >&2
fi
