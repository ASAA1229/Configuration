# Endpoint platform architecture

Status: design baseline 2026-11-30, checked against the code on 2026-12-19. Machine-readable form: `platform/contracts/architecture.v1.json` (validated by `checks/test/architecture-contract.test.mjs`). Where this narrative and the JSON contract differ, the JSON contract is authoritative. HTTP surface: `platform/contracts/openapi.v1.json` (served under `/api/v1`). Real Windows enforcement, Windows 11 laptop end-to-end and real-device performance are NOT VERIFIED: no physical test device has been used yet.

## Scope

An employee laptop and application security platform: company login, Google Authenticator TOTP MFA, device management, endpoint protection, and centralized software distribution. It integrates the existing foundation (Keycloak realm, TOTP, config schemas, environment profiles, data-locality, secret references, dependency approval, drift checks, policy history, diagnostics) and does not replace it. Zero cost: free and local tooling only; no paid code-signing, MDM or EDR.

## Components

    Employee browser --OIDC+TOTP--> Keycloak (identity)
          | bearer token                 | roles, sessions
          v                              v
    Admin UI / Portal --> Backend API (platform/server) --> SQLite (node:sqlite) + audit chain
                              ^   policy / catalog / package engine (platform/core)
                              | signed device requests (ECDSA P-256)
                      Windows agent (agent/windows, .NET service)
                              | dry-run first
                      Enforcement layer (AppLocker policy generated in audit mode only, never applied; registry: registrySettings
                                         policy, drift audit always, remediation only in enforce mode; WDAC: not implemented)

## Boundaries

- identity: Keycloak authenticates people, enforces TOTP, issues short-lived tokens and holds roles. It makes no device or app decisions.
- device: the backend owns enrollment, the device public key, status, health and revocation. It never authenticates people.
- policy: versioned, signed policies with targeting, rollout rings, diff, rollback and a signed emergency override. Optional four-eyes change control (`POLICY_APPROVAL_REQUIRED=true`): create, publish and rollback become change requests (`/admin/policy-changes`) that a different `config-admin` approves; self-approval is refused, a request filed against an older active version is refused as stale, and every request/decision is in the audit chain. Default off, because a one-admin deployment could not change policies with it on. A new version can be published in stages (rings `pilot`, `broad`, `all`, or a percentage): the previous version stays active, only the devices the rollout reached get the new one, and it can be paused, resumed, widened, finished or rolled back (`/admin/policies/{name}/rollout`). It stops by itself when devices stop being compliant or their agent cannot use the policy. Each step raises the bundle revision, so the agent accepts the earlier content again. Without a plan a version reaches every assigned device at the next sync.
- application: catalog, per-employee assignment, package versions with signed manifests, install history. The agent executes installs; the backend never does.
- audit: append-only hash-chained log, verifiable through the API. Optionally sent, with device events and alerts, to one signed outbound webhook (`docs/deploy/ALERT_WEBHOOK.md`).

## Roles

employee (portal: view catalog, request installs, own sessions), config-helpdesk (read, suspend devices and employees, request MFA reset), config-admin (everything, including approve and revoke devices, policy and package writes, employee lifecycle, emergency override). The backend enforces roles from the verified token; the UI only hides controls. Agent credentials cannot reach `/admin` or `/portal`; bearer tokens cannot reach `/agent`.

## Lifecycles

- Employee: created -> active <-> suspended -> deactivated (deactivation is also allowed from created). Deactivation disables the Keycloak user, revokes sessions and devices, and unassigns applications.
- Device: pending_approval -> approved <-> suspended; terminal states rejected and revoked.
- Package: uploaded -> signed -> assigned -> installed -> removed or revoked.

## MFA

TOTP per RFC 6238 (SHA-1, 6 digits, 30 s), which Google Authenticator supports. Keycloak enforces enrollment (CONFIGURE_TOTP) and verification, including lockout. Recovery is an audited admin-initiated credential reset. One source of truth: with `MFA_SOURCE=keycloak` (and `REQUIRE_PLATFORM_MFA=true`) the company login is the only factor and the platform honours Keycloak's assertion (token `amr` contains `otp`, set by the realm flow `asaa-browser`: password + TOTP, `CONFIGURE_TOTP` default action, otp policy totp/SHA-1/6/30); the platform's own TOTP endpoints answer 409 `MFA_MANAGED_BY_IDP`, and lost-authenticator recovery is a Keycloak credential reset. The default `MFA_SOURCE=platform` keeps the platform's own TOTP (RFC 6238) for deployments whose Keycloak config clients (`config-admin`, `config-portal`) do not yet carry the `oidc-amr-mapper`; the committed realm now defines both clients as public PKCE (S256) clients with the `oidc-amr-mapper`, and the `Platform live identity tests` workflow exercises TOTP and the real clients against a disposable Keycloak. `deploy/local/env.template` still defaults to `MFA_SOURCE=platform`. With `REQUIRE_PLATFORM_MFA=true` an administrator or helpdesk account without an employee record needs the second factor too: the server keeps its authenticator under the sign-in account, and it is set up under "Your sign-in" in the administrator dashboard. If no administrator can get in, somebody with a shell on the server opens a timed, audited break-glass grant for one account (`cli-db.mjs break-glass`, at most 4 hours); the Keycloak `emergency-admin` signs in with password and TOTP as before. Steps: [deploy/PRODUCTION_SAFETY.md](deploy/PRODUCTION_SAFETY.md). The authenticator only generates codes; the backend, device authorization, agent and Windows controls do the protecting.

## Device communication protocol

Enrollment: the agent generates an ECDSA P-256 key (private key stays on the device, DPAPI/TPM where available) and calls `POST /agent/enroll` with a one-time token, the public key and inventory. The device stays pending_approval until an admin approves it.

Every later request carries `X-Device-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature`, where the signature is base64 ECDSA over `METHOD\nPATH\nTIMESTAMP\nNONCE\nhex(sha256(body))`. The backend checks the timestamp window, rejects replayed nonces (audited), and rejects non-approved devices. Routes: status, policy, report, events, assigned packages and downloads, install-status, update and update download. Policies, packages and agent updates carry manifests signed with the server's Ed25519 key, which the agent verifies before applying. The agent pins that key at enrollment; a scheduled roll-over (`SIGNING_NEXT_KEY_PATH`, `SIGNING_NEXT_ACTIVATES_AT`) is published through the signed key set at `GET /agent/keys`. Signatures are accepted in IEEE P1363 (what .NET produces) or DER form.

## Agent and enforcement

The agent syncs policy, runs local compliance checks, monitors installs, self-updates with rollback, detects tampering, and queues events while offline, flushing on reconnect. Offline, the agent enforces the last verified policy from its local cache (re-verified on every load); for access decisions the backend evaluates the latest report against the merged policy (every required check present and passing) and treats a report older than the policy's `maxReportAgeHours` (24 h when no policy sets one) as non-compliant; the decision lists the failures in `complianceFailures`. The monitoring non-compliant report (`GET /admin/reports/non-compliant`) applies the same rule, so it also lists approved devices whose report is stale, that never reported, or that omit a required check. Enforcement defaults to audit; blocking needs policy "enforce", no valid emergency override and no local recovery mode. Local recovery is time-limited (24 h max) and audited. Company access requires an approved device, a passing compliance report, a fresh heartbeat and a TOTP-backed session.

## Registry policy (registrySettings)

Policy type `registrySettings` lists HKLM values (dword, qword, string). Lock-out protection is applied twice, by the server validator (`platform/core/registry.mjs`) and again by the agent (`agent/windows/src/CfgAgent/Settings/RegistrySettings.cs`): only paths under `SOFTWARE\Policies\` and `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\` are accepted, and credential providers, Windows Hello/PIN (PassportForWork), biometrics, Winlogon, LSA and UAC (`EnableLUA`) are refused. Policies merge per value (the most specific target wins; conflicts are reported per value). The agent reads the values every cycle and reports the `registry-baseline` compliance check plus `registry.drift` events. It writes (remediates) only when the merged registry policy is in enforce mode and no emergency override or local recovery mode is active; the prior value is journaled in the protected agent state and `CfgAgent.exe registry-restore` (administrator) puts it back. `CfgAgent.exe registry-audit --policy <file>` is a read-only evaluation of a policy file against the local machine. Verified: read-only audit on a real Windows 11 laptop (2026-12-20). Not verified: enforcing writes on a real device (tested only against an in-memory registry).

## Data and operations

SQLite with ordered SQL migrations, backup and restore through the platform CLI, structured logs, secrets referenced by name only. Package signing uses a locally generated key; Windows code signing of the agent uses a TEMPORARY / TEST DATA certificate (`build.ps1 -TestSign`) until a real certificate is approved.
