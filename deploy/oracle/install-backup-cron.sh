#!/usr/bin/env sh
# Installs (or replaces) a daily cron entry for ./backup.sh for the current user on the VM. Idempotent.
# Usage (on the VM, from deploy/oracle):  ./install-backup-cron.sh [keep]   (default 14). Log: ~/config-backup.log
set -eu
cd "$(dirname "$0")"
KEEP="${1:-14}"
case "$KEEP" in ''|*[!0-9]*) echo "keep must be a whole number" >&2; exit 2 ;; esac
HERE="$(pwd)"
LINE="17 3 * * * cd $HERE && ./backup.sh $KEEP >> \$HOME/config-backup.log 2>&1 # asaa-configuration-backup"
{ crontab -l 2>/dev/null | grep -v '# asaa-configuration-backup$' || true; echo "$LINE"; } | crontab -
crontab -l | grep 'asaa-configuration-backup'
