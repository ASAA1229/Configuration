#!/usr/bin/env sh
# Restores a backup over the live data. Stops the server, restores (old files are kept aside as *.pre-restore-<time>),
# then starts it again. Usage (from deploy/oracle):  ./restore.sh            (lists backups)
#                                                     ./restore.sh <name>     (for example 20261219T120000Z)
set -eu
cd "$(dirname "$0")"
if [ $# -eq 0 ]; then
  docker compose run --rm --no-deps -T configuration node deploy/oracle/sqlite-backup.mjs list
  exit 0
fi
NAME="$1"
case "$NAME" in *[!0-9TZ]*|'') echo "backup name must look like 20261219T120000Z" >&2; exit 2 ;; esac
printf 'Restore %s over the live Configuration data? Type RESTORE to continue: ' "$NAME"
read -r ANSWER
[ "$ANSWER" = "RESTORE" ] || { echo "Nothing was changed."; exit 1; }
docker compose stop configuration
docker compose run --rm --no-deps -T configuration node deploy/oracle/sqlite-backup.mjs restore "$NAME" --yes
docker compose up -d configuration
