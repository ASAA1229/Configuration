# Configuration deployment (CFG-24)

Local, zero-cost deployment of the Configuration platform. Every published port binds to loopback. No secret is stored in the repository: `deploy/local/env.template` holds names and non-secret defaults only, and `deploy/local/.env` is git-ignored.

## Stack

`deploy/local/compose.yml` (project `config-local`) includes `identity/docker-compose.yml` (Keycloak 26.8.1, pinned image digest) and builds the backend from `platform/server/Dockerfile` (pinned `node:22.23.5-alpine` digest). The backend container is read-only, drops all capabilities and keeps its data in the `deploy/local/data` bind mount.

- Backend: http://127.0.0.1:8090 (API `/api/v1`, health `/api/v1/health`, admin UI `/admin/`, portal `/portal/`)
- Keycloak: http://127.0.0.1:8280/realms/asaa

Public deployment on the Oracle Always Free VM (behind the shared Caddy edge, Auth0 sign-in): see [deploy/oracle/README.md](oracle/README.md) and [docs/deploy/AUTH0.md](../docs/deploy/AUTH0.md).

## Provision

PowerShell 7 is required.

```powershell
pwsh deploy/provision.ps1 -Action All -KeycloakAdminUsername <name>
```

Actions: `Backend` (data folders, locally generated Ed25519 signing key that is never overwritten, `.env` from the template, database migration), `Keycloak` (start, apply the realm, harden the master realm; interactive), `Web` (issuer in `platform/web/{admin,portal}/config.json`), `Agent` (builds with `agent/windows/build.ps1`; signs when `CFG_SIGN_THUMBPRINT` is set; prints the `agent/windows/install.ps1` command), `Up`, `Stop`, `Status`, `All` (Backend, Keycloak, Web, then Up). `-DryRun` prints what would happen without changing anything. Secrets (`KEYCLOAK_ADMIN_CLIENT_SECRET`, `ASAA_SERVICE_TOKEN`) are added to `deploy/local/.env` by the owner.

## Backup and restore

`pwsh deploy/backup.ps1` backs up the database (consistent snapshot), package artifacts, Keycloak data (skip with `-SkipKeycloak`) and, with `-ExportRealm`, the realm export. `node deploy/ops/backup.mjs [--out <dir>] [--keep <n>]` backs up the platform side only. Backups carry a SHA-256 manifest and are verified before use.

Restore: stop the backend, then `node deploy/ops/restore.mjs <backup-folder> --force` (existing data is kept aside as `<name>.pre-restore-<time>`). Keycloak: `identity/scripts/backup-data.ps1 -Restore -Archive <zip>`. Drill: `node deploy/ops/restore-test.mjs` on generated sample data (what CI runs), or `--real` against live data without changing it.

## Signing keys

`node deploy/ops/gen-keys.mjs` creates the server Ed25519 signing key (never overwrites; `--rotate` keeps the old pair aside). `--next --at <ISO time>` schedules a roll-over without re-enrolling devices: it prints `SIGNING_NEXT_KEY_PATH` and `SIGNING_NEXT_ACTIVATES_AT`, and agents learn the next key from the signed key set at `GET /api/v1/agent/keys`. Keep the original key in place.

## Releases and rollback

The version is in `deploy/release/VERSION` (currently 0.1.0); `node deploy/release/changelog.mjs` builds the change list from commits. Before an update run `pwsh deploy/rollback.ps1 -Save` (tags the running backend image as `config-server-local:<VERSION>`); to roll back run `pwsh deploy/rollback.ps1 -ToVersion x.y.z [-RestoreBackup <folder>]`. Database migrations are forward-only; rolling back a migration means restoring the backup taken before it (validated by `platform/test/server/migrations.test.mjs`). Realm rollback is a separate, owner-approved ledger action (`node checks/config-cli.mjs history rollback identity/realm/asaa-realm.json <commit> --approval-id <id> --reason <text>`).

No GitHub release has been published and no production deployment is recorded.

## Logs and health

Server logs are JSON lines. `node deploy/ops/collect-logs.mjs` gathers container logs into `deploy/local/logs/` (git-ignored); `node deploy/ops/logview.mjs --level warn --since 1h` views them. `node deploy/ops/monitor.mjs [--once]` polls the loopback endpoints in `deploy/ops/endpoints.json` (backend `/api/v1/health` and the Keycloak OpenID configuration), appends results to `deploy/local/logs/monitor.jsonl` and exits non-zero when anything is down.

## Static web hosting

`platform/web/vercel.json` configures static hosting of the web front-ends: `/` redirects to `/admin/`, with `nosniff`, `X-Frame-Options: DENY` and `no-referrer` headers, and `/api/*` is rewritten (proxied) to the Configuration server on the Oracle VM (`https://config.144-24-159-137.sslip.io/api/*`, see [oracle/README.md](oracle/README.md)). Without that rewrite Vercel answered `/api/v1/health` and every other API call with its own 404 (`X-Vercel-Error: NOT_FOUND`), because the web apps call the API on their own origin (`apiBase: "/api/v1"`). The rewrite takes effect on the next Vercel deployment. Requests arrive at the server from Vercel's addresses, so per-IP rate limits there apply to Vercel's egress, not the browser.

Sign-in settings: each `platform/web/{admin,portal}/config.json` keeps the local Keycloak settings at the top level (`issuer`, `clientId`, `apiBase`; `-Action Web` and the LAN HTTPS proxy rewrite the top-level `issuer`). An optional `hosted` object holds the settings for the public deployment (the shared Auth0 tenant and the Configuration admin/portal Auth0 clients). `platform/web/shared/config.mjs` uses `hosted` only when the page is served from a public host name; loopback, private (RFC 1918), link-local and `*.local` addresses keep Keycloak. After sign-in the UI calls `GET {apiBase}/health`; if the Configuration server does not answer (as on the static Vercel deployment today), it shows who is signed in and that the server is not online yet. The server (`platform/server/jwt.mjs`) currently accepts only Keycloak access tokens with `realm_access.roles`, so Auth0 sign-in on the hosted UI does not yet give API access.

## CI

`.github/workflows/platform-ci.yml` (backend, core, web, e2e, migrations plus restore drill, identity, static analysis, supply chain, deploy files) and `agent-windows-ci.yml` (`dotnet` build and test on `windows-latest`; signed build only when the `AGENT_SIGNING_CERT_BASE64` and `AGENT_SIGNING_CERT_PASSWORD` secrets exist). Certificates are never committed.
