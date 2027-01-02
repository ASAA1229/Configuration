# ASAA Configuration

Configuration is the ASAA1229 repository for shared policy, identity configuration and the Configuration endpoint platform (employee laptop management). It holds:

- **Policy and checks:** data-locality, install/import and audit policies, the organization's dependency-approval ledger, environment profiles and read-only checks that validate the other ASAA1229 repositories against them.
- **Identity:** the local Keycloak realm `asaa` (Compose definition, realm JSON, PowerShell lifecycle scripts).
- **Endpoint platform:** a backend API, an admin UI and an employee portal (`platform/`), and a Windows agent (`agent/windows/`).
- **Local deployment and operations:** provisioning, backup/restore, rollback, log collection and health monitoring (`deploy/`).

Do not store live `.env` files, credentials, tokens, private employee records or production exports here. The repository is public.

Status and acceptance tracking: [project status](docs/PROJECT_STATUS.md), [epic register](docs/EPIC_REGISTER.md), [epic status](docs/EPIC_STATUS.md), [pending work](docs/PENDING_WORK_REGISTER.md), [release readiness](docs/RELEASE_READINESS.md). Endpoint architecture: [docs/ARCHITECTURE-endpoint.md](docs/ARCHITECTURE-endpoint.md). Deployment: [deploy/README.md](deploy/README.md).

## Repository layout

| Path | Contents |
|---|---|
| `policy/` | `data-locality-policy.json`, `install-import-policy.json`, `audit-policy.json`, the approved-dependency snapshot (`approved-dependencies.json`), approval records (`install-import-approvals.json`), pending requests (`approval-requests.json`), the hash-chained history ledger (`history/ledger.json`) and JSON schemas (`schemas/`) |
| `environments/` | Environment profiles: `base.json` plus `local`, `ci` and `local-prod` overlays |
| `checks/` | Read-only policy checks (`check-all.mjs`, dependency approval, data locality, schemas, secret references, drift), the `config-cli.mjs` command-line tool, a read-only loopback HTTP service (`service.mjs`, default port 8290) and tests |
| `api/config-service.openapi.json` | API contract of the policy check service |
| `contracts/asaa-ecosystem/v1/` | ASAA ecosystem registry, service-manifest and event-envelope schemas |
| `identity/` | Keycloak Compose file, realm `realm/asaa-realm.json`, scripts in `scripts/` (start/stop/status, apply-realm, harden-master, users, employee lifecycle, MFA reset/recovery codes, emergency access, backup/export) |
| `platform/server/` | Backend API (Node standard library, `node:sqlite`), migrations in `migrations/`, Dockerfile |
| `platform/core/` | Policy, catalog, package, rollout, override and audit engine used by the backend |
| `platform/web/` | Static admin UI (`admin/`), employee portal (`portal/`), shared modules, a dev server with an optional mock API, and `vercel.json` for static hosting |
| `platform/contracts/` | Backend OpenAPI contract (`openapi.v1.json`), architecture contract (`architecture.v1.json`) and signed sample payloads (`fixtures/`) |
| `platform/test/` | Tests for server, core, web, identity (offline and live Keycloak) and e2e |
| `agent/windows/` | .NET (`net11.0-windows`) Windows agent service, tests and build/install/sign scripts |
| `deploy/` | Local Compose stack, provisioning, backup/restore, rollback, release, ops tools and CI helper scripts |
| `reports/` | Last committed policy report (`policy-check-current.json`) |

## Policy checks

Node.js 24 with built-in modules only; nothing to install. From the repository root:

```powershell
node --test checks/test/*.test.mjs
node checks/check-all.mjs --env ci --out policy-report.json   # --env local|ci|local-prod, --json for the machine-readable report
node checks/config-cli.mjs history verify                     # verify the policy history ledger chain
```

The checks are read-only against the other repositories. A failed dependency-approval check means a new dependency, image, tool or import needs an approval record before the approved snapshot changes. Do not bypass the check by editing the snapshot alone. `checks/config-cli.mjs` also covers environment profiles, inventory, image classification, approval requests/records and history diff/rollback; its file header documents every command. `node checks/service.mjs [--port 8290]` serves the same checks as a read-only, loopback-only HTTP API (contract `api/config-service.openapi.json`).

## Endpoint platform backend

Run from `platform/` (Node 24 or later; no packages to install):

```powershell
npm start                             # http://127.0.0.1:8443/api/v1 by default (HOST/PORT override; the Compose stack uses 8090)
npm test                              # node:test suites in platform/test/server
npm run test:e2e                      # platform/test/e2e
npm run db:migrate                    # apply platform/server/migrations/*.sql
npm run db:backup                     # back up into <DATA_DIR>/backups (or: npm run db:backup -- <file>)
npm run db:restore -- <backup-file>   # stop the server first; the previous database file is kept beside it
npm run openapi                       # regenerate platform/contracts/openapi.v1.json
```

The API is served under `/api/v1` with these groups: `/health`, `/me` (profile, own MFA and sessions), `/agent/*` (signed device requests: enroll, status, keys, policy, report, events, packages, install status, update, access), `/admin/*` (employees, departments, assignments, enrollment tokens, devices, applications, packages and rollouts, agent releases, policies with versions/diff/rollback and staged rollouts, overrides, access evaluation, backups, monitoring, reports, events, audit and audit verification, webhook deliveries, identity actions, ASAA sync) and `/portal/*` (me, catalog, install requests, history, access). The service manifest is at `/.well-known/asaa-service`. When `WEB_ROOT` (default `platform/web`) exists, the admin UI and portal are served at `/admin/` and `/portal/`.

The server reads the process environment only (no `.env` loading). `platform/server/.env.example` lists the main variable names. Variables read by the code:

| Variable | Default / effect |
|---|---|
| `HOST`, `PORT`, `LOG_LEVEL` | `127.0.0.1`, `8443`, `info` |
| `DATA_DIR`, `DB_PATH`, `BACKUP_DIR`, `PACKAGE_STORE_DIR` | `platform/server/.data` (git-ignored), `configuration.db`, `backups/`, `packages/` under it |
| `SIGNING_KEY_PATH` | `<DATA_DIR>/keys/server-signing.pem`; a development Ed25519 key is generated there on first run |
| `SIGNING_NEXT_KEY_PATH`, `SIGNING_NEXT_ACTIVATES_AT` | Scheduled signing-key roll-over (see `deploy/ops/gen-keys.mjs --next`) |
| `PACKAGE_TRUSTED_KEYS_DIR` | Extra trusted package-signing public keys |
| `CORS_ALLOWED_ORIGINS`, `MAX_JSON_BODY_BYTES`, `MAX_ARTIFACT_BYTES`, `TIMESTAMP_WINDOW_SECONDS` | none, 1 MiB, 512 MiB, 300 s |
| `KEYCLOAK_ISSUER`, `KEYCLOAK_JWKS_URL`, `KEYCLOAK_ALLOWED_CLIENTS` | User JWT verification; without an issuer, user endpoints return 401. Allowed clients default to `config-admin,config-portal` |
| `KEYCLOAK_ADMIN_CLIENT_ID`, `KEYCLOAK_ADMIN_CLIENT_SECRET` | Optional; without them employee suspend/deactivate is recorded as queued identity actions |
| `MFA_SOURCE`, `REQUIRE_PLATFORM_MFA`, `SESSION_IDLE_MINUTES` | `platform` (own TOTP) or `keycloak` (trust the token `amr`); `false`; `480`. When required, it covers administrators without an employee record too; break-glass: [docs/deploy/PRODUCTION_SAFETY.md](docs/deploy/PRODUCTION_SAFETY.md) |
| `PORTAL_URL`, `UNINSTALL_UNASSIGNED`, `AUTO_SUSPEND_ON_TAMPER`, `WEB_ROOT` | Agent policy hints and static web root |
| `BACKUP_MAX_AGE_HOURS` | `26` with `CONFIG_ENVIRONMENT=production`, otherwise off. An older, failed, unencrypted or never copied backup shows in `/admin/status`, Monitoring and the service manifest |
| `POLICY_APPROVAL_REQUIRED` | `false`. When `true`, policy create/publish/rollback answer 202 with a change request that a different `config-admin` must approve (`/admin/policy-changes`); needs at least two admins |
| `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET`, `ALERT_WEBHOOK_SEND` | Off when the address is empty. Signed alerts, device events and audit entries to one HTTPS receiver, for example a SIEM: [docs/deploy/ALERT_WEBHOOK.md](docs/deploy/ALERT_WEBHOOK.md) |
| `ASAA_API_BASE_URL`, `ASAA_SERVICE_TOKEN` | Read-only ASAA HR employee/department integration; reports not available when unset |
| `CONFIG_ENVIRONMENT`, `CONFIG_BUILD_COMMIT` | Reported in the `/.well-known/asaa-service` manifest |

## Web front-ends

```powershell
node platform/web/dev-server.mjs --mock          # http://127.0.0.1:8088/admin/ and /portal/ with a mock API and mock identity provider (TEMPORARY / TEST DATA)
node deploy/ci/run-tests.mjs web                 # web tests; the browser tests skip unless playwright-core is installed in platform/test/web
node deploy/ci/run-tests.mjs browser             # only the browser tests; a skipped test fails (as in CI)
```

## Identity

`identity/docker-compose.yml` runs Keycloak 26.8.1 (pinned digest) on `http://127.0.0.1:8280` (realm `asaa`). Copy `identity/.env.example` to `identity/.env`, set `KC_BOOTSTRAP_ADMIN_PASSWORD` yourself, then use `identity/scripts/start.ps1`, `apply-realm.ps1` and `status.ps1`. The realm's browser flow `asaa-browser` requires password plus TOTP (SHA-1, 6 digits, 30 s, Google Authenticator compatible). The Google and Microsoft identity providers are defined but disabled. Offline realm tests run with `node deploy/ci/run-tests.mjs identity`; the live Keycloak tests run in the `Platform live identity tests` workflow.

## Windows agent

Built and tested on Windows with the .NET 11 SDK: `./agent/windows/build.ps1` (`-Zip` for a ZIP installer, `-TestSign` for a temporary self-signed test certificate). Install and remove with `agent/windows/install.ps1` and `uninstall.ps1`. There is no MSI (WiX is not installed). Code signing with a real certificate is not set up.

## CI

| Workflow | Runs |
|---|---|
| `organization-policy-ci.yml` (ASAA Organization Policy CI) | `checks` unit tests and `check-all.mjs --env ci` against the ASAA1229 repositories |
| `platform-ci.yml` (Platform CI) | backend, core, web, browser tests (a skip fails the job), migrations plus restore drill, encrypted backup and restore in the production image, e2e, identity, static analysis (syntax sweep, unsafe-pattern lint), supply chain (dependency approval, image pin verification, ledger verify), deploy files |
| `platform-live-identity.yml` | Disposable Keycloak container: live MFA and client tests |
| `production-live-check.yml` | Daily from `main`: compares the live commit with `main` and reads the backup state (`deploy/ops/check-live-commit.mjs`) |
| `agent-windows-ci.yml` | `dotnet` build and test on `windows-latest`; signed build only when the `AGENT_SIGNING_CERT_*` secrets exist |
| `organization-gates.yml` | Shared change-control check from `ASAA1229/organization` (branch flow, owner-authorized promotion, PR body) |

All run on pull requests into `new`, `dev` and `main`; most also run on pushes to `new`.

## Change control

1. Work on a `fix-<topic>` branch cut from `new` and open the PR into `new`.
2. Record dependency, image, tool and import approvals in the approval ledger together with the snapshot change; never refresh the approved snapshot silently.
3. Run the checks that cover the change.
4. Promotion from `new` to `dev` and `main` is owner-authorized only (`owner-authorized-promotion` label).

The standard branches are `main`, `dev`, `new`, `fix` and `test`.
