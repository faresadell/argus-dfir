#!/usr/bin/env bash
# Installs / removes the ARGUS engine runner systemd service (deploy/systemd/argus-engine-runner.service). Idempotent. Needs root unless --root is used.
#   install_engine_runner.sh install   [--prefix /opt/argus] [--enable] [--root DIR] [--no-systemctl]
#   install_engine_runner.sh uninstall [--purge] [--root DIR] [--no-systemctl]
# It never creates, prints or copies a secret: the service account password and the database URL are credentials YOU place in /etc/argus/secrets
# (root-only) after creating the ARGUS service account. It never enables/starts the service unless --enable is given, never touches /var/lib/argus
# or /etc/argus/secrets (not even with --purge), and does not touch the Owner Signing Key or the trust registry.
set -euo pipefail

UNIT=argus-engine-runner.service
SVC_USER=argus-engine
PREFIX=/opt/argus
ROOT=""
ENABLE=0
PURGE=0
SYSTEMCTL=1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "error: $*" >&2; exit 2; }

[ $# -ge 1 ] || { usage >&2; exit 2; }
ACTION="$1"; shift
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX="$2"; shift 2;;
    --root) [ $# -ge 2 ] || die "--root needs a value"; ROOT="${2%/}"; SYSTEMCTL=0; shift 2;;
    --enable) ENABLE=1; shift;;
    --purge) PURGE=1; shift;;
    --no-systemctl) SYSTEMCTL=0; shift;;
    -h|--help) usage; exit 0;;
    *) die "unknown option: $1";;
  esac
done
case "$PREFIX" in /*) ;; *) die "--prefix must be an absolute path";; esac
case "$PREFIX" in *[!A-Za-z0-9_./-]*) die "--prefix contains characters not allowed in a unit path";; esac
if [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then die "run as root (or use --root DIR for a staging directory)"; fi

UNIT_DST="$ROOT/etc/systemd/system/$UNIT"
ENV_DST="$ROOT/etc/argus/engine-runner.env"

install_unit() {
  [ -f "$HERE/deploy/systemd/$UNIT" ] || die "missing $HERE/deploy/systemd/$UNIT"
  install -d -m 0755 "$(dirname "$UNIT_DST")"
  # only the install prefix is rewritten; nothing else in the unit is templated
  sed "s#/opt/argus#$PREFIX#g" "$HERE/deploy/systemd/$UNIT" > "$UNIT_DST.tmp"
  chmod 0644 "$UNIT_DST.tmp"; mv "$UNIT_DST.tmp" "$UNIT_DST"
  echo "installed $UNIT_DST"
}

case "$ACTION" in
  install)
    if [ -z "$ROOT" ] && ! getent passwd "$SVC_USER" >/dev/null; then
      getent group "$SVC_USER" >/dev/null || groupadd --system "$SVC_USER"
      useradd --system --gid "$SVC_USER" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SVC_USER"
      echo "created system user $SVC_USER"
    fi
    install_unit
    install -d -m 0755 "$ROOT/etc/argus"
    install -d -m 0700 "$ROOT/etc/argus/secrets"
    if [ ! -e "$ENV_DST" ]; then
      cat > "$ENV_DST.tmp" <<'ENVEOF'
# ARGUS engine runner configuration. NO secrets here: the database URL and the service-account password are systemd credentials
# (/etc/argus/secrets/engine_runner_database_url, /etc/argus/secrets/engine_runner_password; root:root 0600).
ARGUS_ENV=production
ARGUS_DB_BACKEND=postgres
ARGUS_DATA_DIR=/var/lib/argus
ARGUS_AUTH=session
# the dedicated ARGUS account the runner logs in as (examiner role, member of NO case): python -m argus_core.cli user-create --username svc-engine --role examiner   (as an admin session)
ARGUS_RUNNER_USERNAME=svc-engine
# tunables (defaults shown): concurrent requests 1..8, idle poll seconds, drain seconds on SIGTERM (<=60), lease seconds 5..600
#ARGUS_RUNNER_MAX_REQUESTS=2
#ARGUS_RUNNER_IDLE_POLL_S=1.0
#ARGUS_RUNNER_DRAIN_S=30
#ARGUS_RUNNER_LEASE_S=60
ENVEOF
      chmod 0640 "$ENV_DST.tmp"; mv "$ENV_DST.tmp" "$ENV_DST"
      [ -n "$ROOT" ] || chgrp "$SVC_USER" "$ENV_DST"
      echo "created $ENV_DST (review it)"
    else
      echo "kept existing $ENV_DST"
    fi
    if [ "$SYSTEMCTL" -eq 1 ]; then
      if command -v systemd-analyze >/dev/null; then
        systemd-analyze verify "$UNIT_DST" 2>&1 | sed 's/^/verify: /' || true   # informational: it flags a missing venv on hosts without one
      fi
      systemctl daemon-reload
      [ "$ENABLE" -eq 1 ] && systemctl enable --now "$UNIT"
    fi
    cat <<EOF

Next steps (nothing was started):
  1. Create the service account (it needs no case access):   python -m argus_core.cli user-create --username svc-engine --role examiner   (as an admin session)
  2. Put its password in /etc/argus/secrets/engine_runner_password and the database URL in /etc/argus/secrets/engine_runner_database_url (root, 0600)
  3. Give group $SVC_USER read/write on the evidence store / anchors under ARGUS_DATA_DIR
  4. Start:  systemctl enable --now $UNIT   (every start first runs 'argus_runner check'; an invalid setup fails with exit 2 and the reasons in
     'journalctl -u $UNIT')
  5. Health: RUNTIME_DIRECTORY=/run/argus-engine python -m argus_runner status   (0 healthy, 3 degraded, 2 starting/draining, 1 down/stale)
EOF
    ;;
  uninstall)
    if [ "$SYSTEMCTL" -eq 1 ]; then
      systemctl disable --now "$UNIT" 2>/dev/null || true
    fi
    rm -f "$UNIT_DST" && echo "removed $UNIT_DST"
    if [ "$PURGE" -eq 1 ]; then
      rm -f "$ENV_DST" && echo "removed $ENV_DST"
      if [ -z "$ROOT" ] && getent passwd "$SVC_USER" >/dev/null; then userdel "$SVC_USER" 2>/dev/null || true; echo "removed user $SVC_USER"; fi
    fi
    [ "$SYSTEMCTL" -eq 1 ] && systemctl daemon-reload
    echo "kept: /etc/argus/secrets, /var/lib/argus (never removed by this script)"
    ;;
  *) usage >&2; exit 2;;
esac
