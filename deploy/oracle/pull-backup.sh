#!/usr/bin/env sh
# Copies the newest encrypted backup from the server to this machine, checks it, and tells the server it arrived.
# Run on the operator's machine, not on the VM:  deploy/oracle/pull-backup.sh <folder> [keep]   (keep: default 30)
# Environment: CONFIG_VM, CONFIG_VM_KEY and CONFIG_VM_DIR as in ship.sh.
# Only encrypted backups are copied. Do not keep the backup private key in the same folder.
set -eu
DEST="${1:?usage: pull-backup.sh <folder> [keep]}"
KEEP="${2:-30}"
case "$KEEP" in ''|0|*[!0-9]*) echo "keep must be a whole number above 0" >&2; exit 2 ;; esac
VM="${CONFIG_VM:-ubuntu@144.24.159.137}"
KEY="${CONFIG_VM_KEY:-$HOME/.ssh/asaa1229_oracle}"
DIR="${CONFIG_VM_DIR:-/opt/asaa/configuration}"
TOOL="cd '$DIR/deploy/oracle' && docker compose exec -T configuration"
mkdir -p "$DEST"
LATEST="$(ssh -i "$KEY" "$VM" "$TOOL node deploy/oracle/sqlite-backup.mjs latest" < /dev/null)"
NAME="${LATEST%% *}"
SHA="${LATEST##* }"
case "${NAME%.cfgbak}" in *[!0-9TZ]*|'') echo "unexpected answer from the server" >&2; exit 1 ;; esac
case "$SHA" in *[!0-9a-f]*|'') echo "unexpected answer from the server" >&2; exit 1 ;; esac
if [ ! -f "$DEST/$NAME" ]; then
  ssh -i "$KEY" "$VM" "$TOOL cat '/backups/$NAME'" < /dev/null > "$DEST/$NAME.part"
  mv "$DEST/$NAME.part" "$DEST/$NAME"
fi
GOT="$(sha256sum < "$DEST/$NAME" | cut -d' ' -f1)"
if [ "$GOT" != "$SHA" ]; then
  mv "$DEST/$NAME" "$DEST/$NAME.damaged"
  echo "the copy of $NAME is damaged (kept as $NAME.damaged); run this again" >&2
  exit 1
fi
ssh -i "$KEY" "$VM" "$TOOL node deploy/oracle/sqlite-backup.mjs mark-copied '$NAME' '$GOT'" < /dev/null
ls "$DEST" | grep -E '^[0-9]{8}T[0-9]{6}Z\.cfgbak$' | sort -r | tail -n "+$((KEEP + 1))" | while read -r OLD; do
  rm -f "${DEST:?}/${OLD:?}"
done
echo "copied and checked: $DEST/$NAME"
