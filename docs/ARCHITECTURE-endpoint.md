# Endpoint platform architecture

Status: design baseline, 2026-11-30. Machine-readable form: `platform/contracts/architecture.v1.json` (validated by `checks/test/architecture-contract.test.mjs`). HTTP surface: `platform/contracts/openapi.v1.json` (backend lane). Real Windows enforcement, Windows 11 laptop end-to-end and real-device performance are NOT_YET_AVAILABLE pending a test laptop.

## Scope

An employee laptop and application security platform: company login, Google Authenticator TOTP MFA, device management, endpoint protection, and centralized software distribution. It integrates the existing foundation (Keycloak realm, TOTP, config schemas, environment profiles, data-locality, secret references, dependency approval, drift checks, policy history, diagnostics) and does not replace it. Zero cost: free and local tooling only; no paid code-signing, MDM or EDR.

## Components

    Employee browser --OIDC+TOTP--> Keycloak (identity)
          | bearer token                 | roles, sessions
          v                              v
    Admin UI / Portal --> Backend API (platform/server) --> SQLite + audit chain
                              ^   policy / catalog / package engine (platform/core)
                              | signed device requests (ECDSA P-256)
                      Windows agent (agent/windows, .NET service)
                              | dry-run first
                      Enforcement layer (AppLocker/WDAC/registry: NOT_YET_AVAILABLE for real application)

## Boundaries

- identity: Keycloak authenticates people, enforces TOTP, issues short-lived tokens and holds roles. It makes no device or app decisions.
- device: the backend owns enrollment, the device public key, status, health and revocation. It never authenticates people.
- policy: versioned, signed policies with targeting, rollout rings, diff, rollback and a signed emergency override.
- application: catalog, per-employee assignment, package versions with signed manifests, install history. The agent executes installs; the backend never does.
- audit: append-only hash-chained log, verifiable through the API.

## Roles

employee (portal: view catalog, request installs, own sessions), config-helpdesk (read, suspend devices and employees, request MFA reset), config-admin (everything, including approve and revoke devices, policy and package writes, employee lifecycle, emergency override). The backend enforces roles from the verified token; the UI only hides controls. Agent credentials cannot reach `/admin` or `/portal`; bearer tokens cannot reach `/agent`.

## Lifecycles

- Employee: invited -> active <-> suspended -> deactivated. Deactivation disables the Keycloak user, revokes sessions and devices, and unassigns applications.
- Device: pending_approval -> approved <-> suspended; terminal states rejected and revoked.
- Package: uploaded -> signed -> assigned -> installed -> removed or revoked.

## MFA

TOTP per RFC 6238 (SHA-1, 6 digits, 30 s), which Google Authenticator supports. Keycloak enforces enrollment (CONFIGURE_TOTP) and verification, including lockout. Recovery is an audited admin-initiated credential reset. One source of truth: with `MFA_SOURCE=keycloak` (and `REQUIRE_PLATFORM_MFA=true`) the company login is the only factor and the platform honours Keycloak's assertion (token `amr` contains `otp`, set by the realm flow `asaa-browser`: password + TOTP, `CONFIGURE_TOTP` default action, otp policy totp/SHA-1/6/30); the platform's own TOTP endpoints answer 409 `MFA_MANAGED_BY_IDP`, and lost-authenticator recovery is a Keycloak credential reset. The default `MFA_SOURCE=platform` keeps the platform's own TOTP (RFC 6238) for deployments whose Keycloak config clients (`config-admin`, `config-portal`) do not yet carry the `oidc-amr-mapper`; the committed realm does not define those two clients yet (identity work in progress), and a live Keycloak test is NOT_YET_AVAILABLE here (Docker daemon not reachable; no committed non-secret dev credentials). Unlinked break-glass admins are never locked out by the platform gate. The authenticator only generates codes; the backend, device authorization, agent and Windows controls do the protecting.

## Device communication protocol

Enrollment: the agent generates an ECDSA P-256 key (private key stays on the device, DPAPI/TPM where available) and calls `POST /agent/enroll` with a one-time token, the public key and inventory. The device stays pending_approval until an admin approves it.

Every later request carries `X-Device-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature`, where the signature is base64 DER ECDSA over `METHOD\nPATH\nTIMESTAMP\nNONCE\nhex(sha256(body))`. The backend checks the timestamp window, rejects replayed nonces (audited), and rejects non-approved devices. Routes: status, policy, report, events, assigned packages and downloads, install-status, update and update download. Policies, packages and agent updates carry signed manifests that the agent verifies before applying.

## Agent and enforcement

The agent syncs policy, runs local compliance checks, monitors installs, self-updates with rollback, detects tampering, and queues events while offline, flushing on reconnect. Offline mode enforces the last verified policy for a policy-defined maximum age. Enforcement defaults to audit; blocking needs policy "enforce", no valid emergency override and no local recovery mode. Local recovery is time-limited (24 h max) and audited. Company access requires an approved device, a passing compliance report, a fresh heartbeat and a TOTP-backed session.

## Data and operations

SQLite with ordered SQL migrations, backup and restore through the platform CLI, structured logs, secrets referenced by name only. Package signing uses a TEMPORARY / TEST DATA key until a real certificate is approved (NOT_YET_AVAILABLE).
