#!/usr/bin/env sh
# Verified backup of the Configuration server data (SQLite snapshot, packages, signing key) into the config-backups
# volume. Safe while the server runs. Usage (from deploy/oracle):  ./backup.sh [keep]   (default: keep the newest 14)
# Copy a backup off the VM:  docker compose cp configuration:/backups/<name> ./<name>
set -eu
cd "$(dirname "$0")"
KEEP="${1:-14}"
case "$KEEP" in ''|*[!0-9]*) echo "keep must be a whole number" >&2; exit 2 ;; esac
docker compose exec -T configuration node deploy/oracle/sqlite-backup.mjs backup --keep "$KEEP"
