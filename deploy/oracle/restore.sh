#!/usr/bin/env sh
# Restores a backup over the live data. Stops the server, restores (old files are kept aside as *.pre-restore-<time>),
# then starts it again. Usage (from deploy/oracle):
#   ./restore.sh                                       lists backups
#   ./restore.sh 20261219T120000Z                      a plain backup
#   ./restore.sh 20261219T120000Z.cfgbak <key-file>    an encrypted backup
# The private key is passed through standard input and never enters the container or a volume. Put the key file in
# memory (/dev/shm) for the restore and remove it straight after. A key file with a passphrase: export
# BACKUP_KEY_PASSPHRASE first.
set -eu
cd "$(dirname "$0")"
if [ $# -eq 0 ]; then
  docker compose run --rm --no-deps -T configuration node deploy/oracle/sqlite-backup.mjs list
  exit 0
fi
NAME="$1"
KEYFILE="${2:-}"
case "${NAME%.cfgbak}" in *[!0-9TZ]*|'') echo "backup name must look like 20261219T120000Z or 20261219T120000Z.cfgbak" >&2; exit 2 ;; esac
case "$NAME" in *.cfgbak) [ -r "$KEYFILE" ] || { echo "this backup is encrypted: give the private key file as the second argument" >&2; exit 2; } ;; esac
printf 'Restore %s over the live Configuration data? Type RESTORE to continue: ' "$NAME"
read -r ANSWER
[ "$ANSWER" = "RESTORE" ] || { echo "Nothing was changed."; exit 1; }
docker compose stop configuration
STATUS=0
if [ -n "$KEYFILE" ]; then
  docker compose run --rm --no-deps -T -e BACKUP_KEY_PASSPHRASE configuration node deploy/oracle/sqlite-backup.mjs restore "$NAME" --yes --key-stdin < "$KEYFILE" || STATUS=$?
else
  docker compose run --rm --no-deps -T configuration node deploy/oracle/sqlite-backup.mjs restore "$NAME" --yes < /dev/null || STATUS=$?
fi
# A wrong key or a damaged backup is found before anything is moved, so the server starts again in that case too.
docker compose up -d configuration
[ "$STATUS" -eq 0 ] || { echo "THE RESTORE FAILED: read the message above." >&2; exit "$STATUS"; }
