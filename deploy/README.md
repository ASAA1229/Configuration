# Configuration deployment (CFG-24)

Local, zero-cost deployment of the Configuration platform. Everything binds to loopback. No secret is stored in the repository: `deploy/local/env.template` holds names and non-secret defaults only, and `deploy/local/.env` is git-ignored.

## Stack
`deploy/local/compose.yml` includes `identity/docker-compose.yml` (Keycloak, pinned image digest) and builds the backend from `platform/server/Dockerfile` (pinned `node:22.23.5-alpine` digest). Backend: http://127.0.0.1:8090 (admin at `/admin/`, portal at `/portal/`). Keycloak: http://127.0.0.1:8280/realms/asaa.

## Provision
```
pwsh deploy/provision.ps1 -Action All -KeycloakAdminUsername <name>
```
Actions: `Backend` (data folders, locally generated Ed25519 signing key that is never overwritten, `.env` from the template, database migrate), `Keycloak` (start, apply realm, harden master), `Web` (issuer in `platform/web/*/config.json`), `Agent` (builds with `agent/windows/build.ps1`; signing uses `CFG_SIGN_THUMBPRINT`; install with `agent/windows/install.ps1`), `Up`, `Stop`, `Status`. `-DryRun` prints without changing anything.

## Backup and restore
`pwsh deploy/backup.ps1` backs up the database (consistent snapshot), package artifacts, Keycloak data and, with `-ExportRealm`, the realm export. Backups carry a SHA-256 manifest and are verified before use. Restore: stop the backend, `node deploy/ops/restore.mjs <backup-folder> --force`; Keycloak: `identity/scripts/backup-data.ps1 -Restore -Archive <zip>`. Drill: `node deploy/ops/restore-test.mjs` (`--real` drills against live data without changing it).

## Releases and rollback
Version is `deploy/release/VERSION`; `node deploy/release/changelog.mjs` builds the change list from commits. Before an update run `pwsh deploy/rollback.ps1 -Save`; to roll back `pwsh deploy/rollback.ps1 -ToVersion x.y.z [-RestoreBackup <folder>]`. Database migrations are forward-only; the rollback of a migration is restoring the backup taken before it (validated by `platform/test/server/migrations.test.mjs`). Realm rollback is a separate, owner-approved ledger action (`node checks/config-cli.mjs history rollback ...`).

## Logs and health
Server logs are JSON lines. `node deploy/ops/collect-logs.mjs` gathers container logs into `deploy/local/logs/`; `node deploy/ops/logview.mjs --level warn --since 1h` views them. `node deploy/ops/monitor.mjs [--once]` polls `/health` and Keycloak, exits non-zero when anything is down.

## CI
`.github/workflows/platform-ci.yml` (backend, core, web, e2e, migrations, identity, static analysis, supply chain, deploy files) and `agent-windows-ci.yml` (dotnet build/test on windows-latest; signed installer only when `AGENT_SIGNING_CERT_BASE64` and `AGENT_SIGNING_CERT_PASSWORD` secrets exist). Certificates are never committed.
