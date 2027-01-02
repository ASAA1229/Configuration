# Capability Register: Configuration (enterprise endpoint, identity and security management)

**Assessed:** 2026-12-20, against `origin/new` at `d8a33e3` (PR #66 merge).
**Method:** a capability counts as Implemented only when the code exists on `new` and tests that exercise it pass. Live verification is stated separately. Documentation claims were not counted.
**Benchmarks:** Microsoft Intune, Configuration Manager (SCCM), Jamf Pro/Connect, CrowdStrike Falcon, and Okta (Device Trust / Device Access).

This register sits beside, and does not replace, the epic-level view in `EPIC_REGISTER.md` / `EPIC_STATUS.md`. The 54.2% there is an epic score and is a separate measure from the percentage below.

**Updated 2026-12-30:** PRs #67 to #70 were merged on 2026-12-20 and are on `main`. Their seven rows and the totals now say so. Other rows were not reassessed.

**Updated 2027-01-02:** CFG-POL-07, CFG-DRIFT-04 and CFG-AUD-04 were built. Their rows, the totals and the gap list now say so. None of them has run on a real device or with a real SIEM. Other rows were not reassessed.

## Evidence baseline (2026-12-20)

| Check | Result |
|---|---|
| GitHub Actions on `new` @ d8a33e3 | Platform CI 50504082332 success; Organization Policy CI 50504082334 success; Platform live identity tests 50504082390 success (disposable Keycloak). Windows agent CI last ran on `new` 2026-12-12 (48933223566, success); it runs only when `agent/windows/**` changes. |
| `node --test checks/test/*.test.mjs` | 37/37 pass |
| `node deploy/ci/run-tests.mjs server` | 161/161 pass |
| `... core` | 30/30 pass |
| `... web` | 101 pass, 9 skipped, 0 fail |
| `... identity` | 25 pass, 37 skipped (they need a live Keycloak; CI runs them in the live identity workflow) |
| `node --test platform/test/server/migrations.test.mjs` | 5/5 pass |
| `node deploy/ci/syntax-sweep.mjs` | 163 files, 0 failures |
| Agent `dotnet run --project agent/windows/tests/CfgAgent.Tests` (.NET 11.0.101, local) | 52 passed, 0 failed |
| `node checks/check-all.mjs --env ci` (local worktree) | data-locality FAIL only because sibling repositories are not checked out next to a worktree; passes in Organization Policy CI |

**Real endpoint (the owner's Windows 11 Home laptop), read-only only:**
- The `CfgAgent` service is not installed.
- `Get-AppLockerPolicy` is not available: AppLocker cannot be used on Windows 11 Home.
- With PR #67, `CfgAgent.exe registry-audit` read real HKLM values in audit mode and wrote nothing.

No enforcing policy was applied to this laptop. No agent enforcement (blocking, killing, installing, registry writes) has been verified on any real device.

## Enforcement levels

- **Enforced**: code applies the control (server, CI, or agent) and tests prove it. Unless the row says otherwise, this is NOT verified on a real endpoint.
- **Audit-only**: the condition is detected and reported; nothing is blocked or changed.
- **Generated-only**: an artifact (for example an AppLocker XML) is produced but never applied.
- **UI-demo**: a screen exists without a working backend behind it.
- **None**: not built.

Status values: **Implemented** (on `new`, tests pass), **Partial**, **Missing**, **Blocked** (needs the owner: credentials, money or hardware).

## Register

| ID | Capability | Benchmark | Evidence | Enforcement | Status | Exact gap | Priority | Depends on |
|---|---|---|---|---|---|---|---|---|
| CFG-DEV-01 | Enrollment with a one-time admin token; device stays pending until an admin approves it | Intune enrollment, Jamf PreStage | `platform/test/server/devices.test.mjs`; agent integration test "enroll -> pending -> approve" | Enforced (server) | Implemented | Never run against a real enrolled device | P1 | — |
| CFG-DEV-02 | Hardware-bound device key (ECDSA P-256, non-exportable CNG; TPM provider when present) | Intune device certificate, Okta Device Trust | `agent/windows/src/CfgAgent/Crypto/DeviceKey.cs`; tests use a software signer | Enforced (agent) | Partial | TPM path never exercised; no TPM key attestation is sent, so the server cannot tell a TPM key from a software key | P2 | DEV-01 |
| CFG-DEV-03 | Signed device requests: timestamp window, nonce replay rejection | Intune MDM channel, Falcon sensor auth | devices tests; agent test "a client without the device key cannot talk to the server" | Enforced (server) | Implemented | — | — | DEV-02 |
| CFG-DEV-04 | Device lifecycle: approve, suspend, revoke, reject; opt-in auto-suspend on a critical tamper event | Intune retire, Falcon network containment | devices and access-ops tests | Enforced (server) | Implemented | Auto-suspend is off by default (`AUTO_SUSPEND_ON_TAMPER`) | P2 | — |
| CFG-DEV-05 | Hardware and software inventory | Intune / SCCM inventory | `Apps/Inventory.cs` unit tests; report ingest tests | Audit-only | Implemented | Not run on a real laptop | P2 | — |
| CFG-DEV-06 | Remote actions (lock, wipe, restart, collect logs) | Intune remote actions, Jamf | none | None | Missing | No command channel to the agent | P2 | DEV-03 |
| CFG-AUTH-01 | Company sign-in, OIDC + PKCE (Keycloak; Auth0 tokens accepted provider-neutrally) | Okta, Entra ID | `oidc-auth.test.mjs`; live identity CI 50504082390 | Enforced (server) | Implemented | The hosted web app has no reachable backend (see ADM-04) | P1 | ADM-04 |
| CFG-AUTH-02 | Platform TOTP MFA (RFC 6238, Google Authenticator): enroll, confirm, verify, replay protection, lockout, one-time recovery codes | Okta Verify, Entra MFA | server MFA tests, `account-factor.test.mjs`, `platform/test/web/mfa.test.mjs` | Enforced (server) only when `REQUIRE_PLATFORM_MFA=true` | Implemented | Off by default (`REQUIRE_PLATFORM_MFA` unset means false), and the deploy templates leave it blank; the server now warns about it. When on, it also covers administrators without an employee record. Never tried by a person with the Google Authenticator app | P0 | owner decision on the deploy env |
| CFG-AUTH-03 | IdP-side TOTP: Keycloak flow `asaa-browser`, `amr=otp` honoured with `MFA_SOURCE=keycloak` | Okta MFA policy | `platform/test/identity/live-mfa.test.mjs` in live identity CI | Enforced (IdP) | Implemented | Auth0 tenant MFA policy NOT VERIFIED | P1 | — |
| CFG-AUTH-04 | Admin MFA reset; session list and revoke | Okta admin console | `auth-employees.test.mjs` | Enforced (server) | Implemented | — | — | — |
| CFG-AUTH-05 | Device-trust-bound app access: approved device, compliant, policy rules | Okta Device Trust, Entra Conditional Access | `access-ops.test.mjs`; PR #69 | Enforced (server API only) | Partial | Stale or incomplete compliance no longer grants access (PR #69). The IdP does not check device posture, so only apps that call `/access` are gated | P0 | AUD-02 |
| CFG-GATE-01 | Block Windows sign-in / desktop until device trust and MFA pass (credential provider) | Okta Device Access (Desktop MFA), Windows Hello for Business | none: the agent acts only after logon | None | Missing | Needs a credential provider and a dedicated test device; high lock-out risk on the owner's laptop | P1 | DEV-01, AUTH-02, test device |
| CFG-GATE-02 | Post-logon session evaluation, managed-access restriction for unmanaged sessions, portal launch | Jamf Connect, Okta FastPass | agent unit tests for `SessionEvaluator` | Audit-only (reports `session.unmanaged`; does not block the Windows session) | Implemented | Never run in a real interactive session | P1 | — |
| CFG-GATE-03 | Local compliance checks: BitLocker, Defender real-time and signature age, firewall (3 profiles), OS build, screen lock, local admins, pending reboot | Intune compliance, Falcon ZTA | `Checks/Compliance.cs`; agent tests with fake facts | Audit-only (reported; used by access decisions) | Implemented | Real fact collection not run on a device | P1 | — |
| CFG-GATE-04 | Emergency override (Ed25519-signed, at most 72 h) and local recovery mode (at most 24 h, admin) | Falcon maintenance token | agent integration test; server policy tests | Enforced (agent forces audit) | Implemented | — | — | POL-04 |
| CFG-APP-01 | Inventory evaluated against allowlist, blocklist and unmanaged installs | Intune discovered apps, Falcon Discover | `AppEvaluator` tests | Audit-only | Implemented | — | — | DEV-05 |
| CFG-APP-02 | Kill blocklisted processes in enforce mode (user-mode sweep with a protected-process list) | Falcon prevention, Defender ASR | `ProcessGuard` match and protected-process unit tests | Enforced (agent, enforce mode) | Partial | Polling sweep, so a process can run briefly. The kill path is not exercised by any test or device | P1 | test device |
| CFG-APP-03 | AppLocker rules generated from the blocklist | Intune AppLocker CSP | AppLocker XML unit test | Generated-only (AuditOnly XML on disk, never applied) | Implemented | AppLocker is unavailable on Windows 11 Home (verified on this laptop) | P2 | — |
| CFG-APP-04 | Kernel-enforced allowlisting (WDAC / App Control for Business) | Intune App Control, Falcon | none | None | Missing | Not built; needs a test device | P1 | test device |
| CFG-APP-05 | Controlled installation: signed manifest, SHA-256, Authenticode publisher check, silent install, status reports, roll back to the previous version | Intune Win32 apps, SCCM | `packages.test.mjs`; agent integration package install | Enforced (agent verifies before install) | Implemented | No real installer run on a device | P1 | POL-04 |
| CFG-APP-06 | Self-service catalog; install requests limited to the approved catalog | Intune Company Portal, Jamf Self Service | portal and web tests; agent `RequestInstall` | Enforced | Implemented | — | — | APP-05 |
| CFG-APP-07 | Staged package rollouts: rings, pause, advance, rollback | SCCM phased deployments | `catalog-rollouts.test.mjs` | Enforced (server) | Implemented | — | — | — |
| CFG-APP-08 | Prevent user-initiated installs outside the catalog | AppLocker MSI rules, Intune | only flagged (`app.unmanaged-install` event) | Audit-only | Partial | Installs are not blocked | P2 | APP-04 |
| CFG-POL-01 | Typed policy schemas and validation | Intune configuration profiles | core policy tests | Enforced (server) | Implemented | — | — | — |
| CFG-POL-02 | Immutable versioning, history, diff | Intune profile versions | `policy.test.mjs` | Enforced | Implemented | — | — | — |
| CFG-POL-03 | Rollback (prior content republished as a new version); agent refuses older bundles | Intune | `policy.test.mjs`; agent `IsRollback` test | Enforced | Implemented | — | — | POL-02 |
| CFG-POL-04 | Ed25519-signed policy bundles, agent verification, signing-key roll-over | Jamf signed profiles | `policy.test.mjs`, `signing-rollover.test.mjs`, agent `RolloverTests` | Enforced (agent rejects tampered bundles) | Implemented | — | — | — |
| CFG-POL-05 | Four-eyes policy approval: request, approve by another admin, reject, withdraw, stale refusal | Intune multi-admin approval, ServiceNow change | PR #68 (`policy-approval.test.mjs`) | Enforced (server) | Implemented | Off by default (`POLICY_APPROVAL_REQUIRED`); needs two admins | P1 | POL-02 |
| CFG-POL-06 | Targeting, precedence, conflict detection | Intune assignments and filters | core policy tests | Enforced | Implemented | — | — | — |
| CFG-POL-07 | Ring rollout of policy changes | Intune deployment rings | `policy-rollouts.test.mjs`, browser test | Enforced (server) | Implemented | Chosen per version; without a plan a version reaches every assigned device on its next sync. Not run with a real device | P2 | POL-02 |
| CFG-POL-08 | Settings that are stored but not enforced are flagged as such | — | PR #70 (`policy-warnings.test.mjs`) | Enforced (server warnings) | Implemented | `update` type, `approvedChannels` and boolean `screenLock` are accepted but not delivered to the agent | P1 | — |
| CFG-WIN-01 | Registry policy (HKLM under Group Policy roots; sign-in surfaces refused on the server and on the agent) | Intune ADMX / OMA-URI, GPO | PR #67; read-only audit on this laptop | Audit-only verified live; enforce mode in code | Implemented | Enforcing writes tested only with an in-memory registry | P1 | test device |
| CFG-WIN-02 | Remediate the security baseline (turn on firewall, Defender, BitLocker) | Intune endpoint security | checks only | Audit-only | Partial | No remediation | P1 | test device |
| CFG-WIN-03 | Local security policy: password, lockout, user rights (secedit) | Intune account protection, GPO | none | None | Missing | — | P2 | test device |
| CFG-WIN-04 | Windows Update management: rings, deferral | Intune Windows Update for Business | `update` schema and merge only; never delivered | None | Partial | The agent receives nothing (flagged by POL-08) | P2 | — |
| CFG-WIN-05 | Local admin management (LAPS-style rotation) | Windows LAPS, Intune | local-admin membership check only | Audit-only | Partial | No password rotation or removal | P2 | — |
| CFG-DRIFT-01 | Endpoint registry drift detection every cycle (`registry-baseline` check, `registry.drift` events) | Intune drift, Falcon | PR #67 | Audit-only | Implemented | — | P1 | WIN-01 |
| CFG-DRIFT-02 | Automatic drift remediation (registry; enforce mode only, never during an override or recovery) | Intune remediations | PR #67 (engine integration test, in-memory registry) | Enforced (code), not verified on a device | Implemented | Device acceptance | P1 | WIN-01, test device |
| CFG-DRIFT-03 | Repository configuration drift, environment profiles, ledger chain | GitOps | `checks/check-drift.mjs`; Organization Policy CI | Enforced (CI) | Implemented | — | — | — |
| CFG-DRIFT-04 | Drift and compliance reporting (non-compliant report, monitoring endpoints) | Intune reports and alerts | monitoring tests, `webhook.test.mjs` | Audit-only | Implemented | Alerts go to one signed webhook, off by default; there is no email. Tested with a local receiver only. The non-compliant report uses the access freshness rule (stale, never-reported and missing-check devices are listed; monitoring-noncompliant.test.mjs) | P2 | — |
| CFG-REC-01 | Server DB backup and restore; forward-only migrations with restore-based down | — | `migrations.test.mjs`, db-audit tests, `oracle-backup.test.mjs` | Enforced | Implemented | Encrypted backups, the copy off the server, the stale-backup warning and the restore test are built; none is switched on on the live server yet (`docs/deploy/PRODUCTION_SAFETY.md`) | — | — |
| CFG-REC-02 | Agent self-update with a health check and rollback | Intune agent | agent update tests | Enforced | Implemented | Production builds are unsigned (SEC-04) | P1 | SEC-04 |
| CFG-REC-03 | Restore the registry values the agent changed (journal) | — | PR #67 | Enforced | Implemented | — | P2 | WIN-01 |
| CFG-SEC-01 | Secrets referenced by name only; CI secret-reference check | — | `checks/check-secret-references.mjs` | Enforced (CI) | Implemented | — | — | — |
| CFG-SEC-02 | Agent state protected with DPAPI (machine) in an admin-only directory | — | `Core/State.cs` | Enforced | Implemented | — | — | — |
| CFG-SEC-03 | Server signing-key management (PEM file, scheduled roll-over) | HSM / KMS | `signing-rollover.test.mjs` | Enforced | Partial | Key stored on disk; no KMS or HSM | P2 | ADM-04 |
| CFG-SEC-04 | Production code-signing of the agent | Authenticode / EV | `build.ps1 -TestSign` only | None | Blocked | Owner item: certificate (costs money) | P1 | owner |
| CFG-SEC-05 | Distribute certificates and secrets to endpoints (Wi-Fi, VPN, SCEP) | Intune SCEP / PKCS | none | None | Missing | — | P3 | — |
| CFG-AUD-01 | Hash-chained, append-only audit log with verification | — | db-audit tests; `/admin/audit/verify` | Enforced | Implemented | — | — | — |
| CFG-AUD-02 | Compliance evaluation for access: required checks present, fresh report | Intune compliance | PR #69 | Enforced (server) | Implemented | — | — | — |
| CFG-AUD-03 | Tamper detection: integrity manifest, service DACL and config | Falcon tamper protection | agent unit tests | Audit-only (events; auto-suspend is opt-in) | Implemented | Not run on a device | P2 | — |
| CFG-AUD-04 | Export audit and events to a SIEM | Falcon, Intune diagnostics | `webhook.test.mjs`, browser test | Audit-only | Implemented | The same webhook sends audit entries and device events in batches, off by default. Its own JSON format, not CEF or syslog; no SIEM product was tried. The filtered audit log can also be downloaded as CSV | P2 | — |
| CFG-AUD-05 | Dependency-approval ledger and CI gate | — | `check-dependency-approval.mjs`; CI | Enforced (CI) | Implemented | — | — | — |
| CFG-ADM-01 | Admin web console | Intune admin center | web tests (mock API and real backend) | UI-demo when hosted (the server enforces when local) | Partial | The Vercel deployment proxies `/api/*` to the Oracle VM server (`platform/web/vercel.json`); live after the next Vercel deploy, not yet verified there | P0 | ADM-04 |
| CFG-ADM-02 | Server-side RBAC (config-admin, config-helpdesk, employee) | Intune RBAC | auth tests | Enforced | Implemented | — | — | — |
| CFG-ADM-03 | Employee lifecycle (onboard, offboard) with IdP sync | Okta lifecycle | `auth-employees.test.mjs` | Enforced | Implemented | — | — | — |
| CFG-ADM-04 | Backend hosted off the laptop | SaaS | Oracle deploy kit and `oracle-deploy.test.mjs`; nothing deployed | None | Blocked | Owner item: VM and credentials. The server currently runs only on the laptop (SQLite) | P0 | owner |
| CFG-MON-01 | Monitoring endpoints: health, connectivity, compliance, security events | — | monitoring tests | Audit-only | Implemented | No production monitoring is wired up | P2 | ADM-04 |

## Totals (58 capabilities)

**By status, on `new` and `main`**

| Status | Count | Rows |
|---|---:|---|
| Implemented | 42 | Includes the seven rows of PRs #67 to #70, and POL-07, DRIFT-04 and AUD-04 |
| Partial | 9 | — |
| Missing | 5 | — |
| Blocked | 2 | — |

**By enforcement level**

| Level | Count |
|---|---:|
| Enforced | 35 |
| Audit-only | 13 |
| Generated-only | 1 |
| UI-demo | 1 |
| None | 8 |

None of the 35 Enforced rows has been verified enforcing on a real endpoint.

**Verified completion** = (Implemented + 0.5 × Partial) / 58:

| Scope | Calculation | Result |
|---|---|---:|
| Baseline, `new` @ d8a33e3 | (32 + 5) / 58 | **63.8%** |
| After PRs #67 to #70 (merged 2026-12-20) | (39 + 5) / 58 | **75.9%** |
| After POL-07, DRIFT-04 and AUD-04 (2027-01-02) | (42 + 4.5) / 58 | **80.2%** |
| Verified enforcing on a real endpoint | — | **0%** |

## Top gaps (priority order)

1. **CFG-ADM-04 / ADM-01 (P0, Blocked):** was "no hosted backend". Since then the server runs on the Oracle VM and administrator sign-in works there (2026-12-29). The rows have not been reassessed.
2. **CFG-AUD-02 / AUTH-05 (P0):** stale or incomplete compliance granted access. Fixed by PR #69, merged.
3. **CFG-AUTH-02 (P0, owner decision):** platform TOTP enforcement is off by default and not set in the deploy templates.
4. **No device acceptance (cross-cutting):** a dedicated Windows 11 Pro/Enterprise test device is needed before any enforcing policy. AppLocker is unavailable on this Home laptop.
5. **CFG-GATE-01 (P1):** no pre-logon gate.
6. **CFG-APP-04 (P1):** no WDAC / App Control allowlisting.
7. **CFG-WIN-02 (P1):** security baseline is checked but not remediated.
8. **CFG-SEC-04 (P1, Blocked):** no production code-signing certificate.
9. **CFG-APP-02 (P1):** process blocking is a polling sweep and is unverified.
10. **CFG-DEV-06 (P2):** no remote actions. Policy rings (POL-07) and the SIEM feed (AUD-04) were built on 2027-01-02.
