#!/usr/bin/env sh
# Ships one commit of this repository to the Oracle VM and rebuilds the server there, without any Git credential on
# the VM. Run on the operator's machine from a clone of the repository:
#   deploy/oracle/ship.sh [ref]          (default origin/main; run `git fetch origin` first)
# Environment: CONFIG_VM (default ubuntu@144.24.159.137), CONFIG_VM_KEY (default ~/.ssh/asaa1229_oracle),
#              CONFIG_VM_DIR (default /opt/asaa/configuration).
# What it does: `git archive` of platform/, checks/ and deploy/ is unpacked into <dir>.next on the VM; the existing
# deploy/oracle/.env is copied across with CONFIG_BUILD_COMMIT set to the shipped commit; the old tree is kept as
# <dir>.prev; then the image is built and started detached (nohup), because SSH sessions drop while the 1 GB VM builds.
# Data is untouched: the compose project name is fixed, so the volumes config-data (database, packages, signing key)
# and config-backups stay attached. Take a backup first (./backup.sh on the VM). Progress: ~/config-deploy.log there.
set -eu
REF="${1:-origin/main}"
VM="${CONFIG_VM:-ubuntu@144.24.159.137}"
KEY="${CONFIG_VM_KEY:-$HOME/.ssh/asaa1229_oracle}"
DIR="${CONFIG_VM_DIR:-/opt/asaa/configuration}"
SHA="$(git rev-parse --short=7 "$REF^{commit}")"
case "$SHA" in *[!0-9a-f]*|'') echo "cannot resolve $REF" >&2; exit 2 ;; esac
echo "Shipping $SHA ($REF) to $VM:$DIR"
git -c core.autocrlf=false archive --format=tar "$SHA" platform checks deploy | ssh -i "$KEY" "$VM" "set -eu
  rm -rf '$DIR.next' && mkdir -p '$DIR.next' && tar -x -C '$DIR.next'
  test -f '$DIR/deploy/oracle/.env' || { echo 'no deploy/oracle/.env on the VM: first start is manual (README)' >&2; exit 3; }
  cp -p '$DIR/deploy/oracle/.env' '$DIR.next/deploy/oracle/.env'
  sed -i 's/^CONFIG_BUILD_COMMIT=.*/CONFIG_BUILD_COMMIT=$SHA/' '$DIR.next/deploy/oracle/.env'
  grep -q '^CONFIG_BUILD_COMMIT=' '$DIR.next/deploy/oracle/.env' || echo 'CONFIG_BUILD_COMMIT=$SHA' >> '$DIR.next/deploy/oracle/.env'
  rm -rf '$DIR.prev' && mv '$DIR' '$DIR.prev' && mv '$DIR.next' '$DIR'
  cd '$DIR/deploy/oracle'
  nohup sh -c 'CONFIG_BUILD_COMMIT=$SHA docker compose build && docker compose up -d && echo DEPLOYED $SHA' > \"\$HOME/config-deploy.log\" 2>&1 < /dev/null &
  echo 'build started on the VM; follow it with: tail -f ~/config-deploy.log'"
