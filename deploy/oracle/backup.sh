#!/usr/bin/env sh
# Verified backup of the Configuration server data (SQLite snapshot, packages, signing key) into the config-backups
# volume, and off the server when BACKUP_UPLOAD_URL is set. With BACKUP_PUBLIC_KEY in .env the backup is one encrypted
# file; the private key is never on this machine. Fails (exit code 1) when the backup or its copy fails, and the server
# then reports it in Monitoring. Safe while the server runs. Usage (from deploy/oracle):  ./backup.sh [keep]   (default: keep the newest 14)
# Copies to your own machine: ./pull-backup.sh, run there.
set -eu
cd "$(dirname "$0")"
KEEP="${1:-14}"
case "$KEEP" in ''|*[!0-9]*) echo "keep must be a whole number" >&2; exit 2 ;; esac
docker compose exec -T configuration node deploy/oracle/sqlite-backup.mjs backup --keep "$KEEP"
