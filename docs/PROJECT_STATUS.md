# Configuration — Enterprise Endpoint and Workstation Control Platform — Project Status

**Review date:** 2026-12-14  
**Reporting window:** 2026-12-13 00:00–23:59 Asia/Kolkata  
**Working branch:** new  
**Code evidence head before this documentation update:** a0ca4cb335b10cbaaf10be91aa5c7a5435196b4d

## Testing status — 2026-12-30

This is the current status. Older sections below are kept as history. Results come from the organization-wide test audit of 2026-12-29, the releases up to 2026-12-30 and the CI runs named here. Feature counts come from [CAPABILITY-REGISTER.md](CAPABILITY-REGISTER.md); they were not recounted on 2026-12-29.

| Measure | Result |
|---|---|
| Release on `main` | `5a0a065b` (2026-12-30); later commits change documentation only |
| Live on | Oracle server; web on Vercel |
| Automated tests | Audit of 2026-12-29: 473 passed, 0 failed, 47 skipped locally (37 of them need a live Keycloak and ASAA). Platform CI on the release: 434 passed, 0 failed, 66 skipped (37 live identity, 20 Windows agent end-to-end that run in the Windows job, 9 web) |
| Coverage | Server 92% of lines, web 76% |
| CI | Platform CI 52717093206, Organization Policy CI 52717093247 on the release; Windows agent CI 52538476079 on `dev`: all passed |
| Features | 39 implemented with passing tests, 10 partly built, 7 not built, 2 blocked (58 rows) |

### Finalised

On `main`, covered by checks, and confirmed working where it runs.

- Administrator sign-in for the owner, including the dashboard and Monitoring.
- Server release `5a0a065b` on the Oracle server (migration `005`): health, database and signing key ok, pages load. The database was backed up first, and the image of `9fcda549` is kept for rollback.
- Private routes refuse anonymous requests (401).

### Implemented and tested

On `main` with passing automated tests. Not yet confirmed by use on the live system.

- Windows agent end-to-end tests: all 20 now run in CI, and a skip fails the job.
- Registry policy with drift detection, four-eyes policy changes and compliance-based access decisions.
- Migrations, backup and restore in CI.

### Production safety: built, not switched on

In the repository with passing tests. The live server does not run it yet; the owner steps are in [deploy/PRODUCTION_SAFETY.md](deploy/PRODUCTION_SAFETY.md).

- Backups encrypted with a public key, a copy off the server (upload or pull), a warning when they stop, and a restore test.
- `/admin/status` and Monitoring show the second-factor, four-eyes and auto-suspend settings. All three stay off until the owner turns them on.
- With the second factor on, administrators without an employee record need it too. Break-glass is a timed, audited command on the server.
- A daily check of the live commit and the backups, and browser tests against the mock and the real server in CI, where a skipped test fails the job.

### Local acceptance pass, 2026-12-29

Every admin and portal page was used in a real browser against the real server code with a test sign-in and test data (config-admin, config-helpdesk, employee; 1280 and 375 px). The fixes were deployed the same evening as `9fcda549`. The workflows have not been repeated signed in on the live system.

- Found: several pages had only ever worked against the mock. Portal Apps and Install history and the admin Audit page failed to render on the real server; several list filters did nothing; policy change requests had no screen. These are fixed and covered in `platform/test/web/real-backend.test.mjs`.
- Live identity workflow, run 52566124786 on `new`: 28 passed, 0 failed (MFA 10, clients 18). The ASAA identity suite still needs a running ASAA API and was not run.
- Local load test, 10 concurrent clients for 36 s on a laptop: reads 145 requests/s, p95 about 95 ms; device check-in 154 requests/s, p95 about 95 to 114 ms; no errors. This is not a capacity figure for the live server.
- Still without a screen (API only): emergency overrides, agent releases, database backups, ASAA sync, and device or role targets for assignments.
- Open decision: `architecture.v1.json` says helpdesk may suspend employees, but the server refuses it; the server lets helpdesk issue enrollment tokens, which the record does not list. The console now offers helpdesk neither.

### Console and portal improvements, released 2026-12-30

On `main` and on the Oracle server as `5a0a065b`. Not yet tried signed in on the live server.

- Audit and Monitoring show events in plain words with names instead of ids, a details window for each event, and filters for type, result and period. A failed install report and a refused app access now count as failures, and a change that is only queued (for example at the sign-in service) shows "Waiting" instead of "Success".
- New on screen: the list of devices that need attention, with the reason and the fix (Monitoring, Devices; the report existed only in the API); a CSV download of the filtered audit log (newest 10,000 events at most); the audit history of one employee or device.
- Ending all sessions of an employee now really queues the sign-out at the sign-in service; before, it was recorded as queued but never sent. Waiting account changes are sent automatically once that service is configured, and they survive the deletion of the employee. It is not configured on the live server, so nothing is sent there. Tested with a stand-in service only.
- On phones each table row is shown as a card. Pages were checked in a browser at 1280, 375 and 320 px, light and dark, against the real server code with test data.

### Implemented, testing pending

- The company portal, signed in as an employee on the live server (passed locally, see above).
- The ASAA live identity suite on the current version (the other 28 live identity tests passed on 2026-12-29).
- Google Authenticator enrollment on a physical managed device.
- Fail-closed protection, application restrictions and policy rollback on a real Windows endpoint. No enforcement has been verified on one.
- Load tests against the live server.
- Code scanning and Dependabot alerts: both are off, an owner setting.

### Not implemented or not complete

- Managed rollout to real endpoints.
- 7 missing and 2 blocked capabilities, and the unfinished parts of 10 more.

## Purpose

Configuration is a coding project for enterprise-managed endpoint/workstation access and restriction. Its target behavior includes approved apps through a company portal, identity verification, Google Authenticator-compatible TOTP approval, and global protection before normal system access.

## Progress

**Current evidence-based progress: 54.2%** across six registered epics.

Scoring: VERIFIED COMPLETE = 1.00; IMPLEMENTED BUT NOT VERIFIED = 0.75; PARTIALLY COMPLETE = 0.50; NOT STARTED = 0; BLOCKED = 0. Each registered epic is equally weighted. Progress is not release readiness.

Calculation: (3 × 0.75 + 2 × 0.50 + 0) / 6 = 54.2%. The historical 12% estimate is not comparable.

## Component status

| Epic | State | Evidence / remaining acceptance |
|---|---|---|
| CFG-EPIC-01 — Identity and strong authentication | IMPLEMENTED BUT NOT VERIFIED | Live disposable Keycloak tests cover TOTP, recovery, PKCE clients and backend JWT validation; physical Google Authenticator/device acceptance remains. |
| CFG-EPIC-02 — Global protection and policy enforcement | PARTIALLY COMPLETE | Cross-repository policy CI passes; actual endpoint fail-closed enforcement on managed Windows devices is not verified. |
| CFG-EPIC-03 — Managed application portal | PARTIALLY COMPLETE | Web tests pass; real portal app availability, installation restriction and update behavior on enrolled endpoints remain. |
| CFG-EPIC-04 — Configuration and policy lifecycle | IMPLEMENTED BUT NOT VERIFIED | Policy schemas, approval inventory, pinned image checks and ledger chain pass; live drift and rollout acceptance remain. |
| CFG-EPIC-05 — Approval, history and recovery | IMPLEMENTED BUT NOT VERIFIED | Owner-delegated GramJS approval recorded; ledger and backup/restore tests pass; full production rollback acceptance remains. |
| CFG-EPIC-06 — Monitoring and enterprise rollout | NOT STARTED | No production endpoint rollout or operational monitoring acceptance was evidenced. |

## Previous-day activity — 13 December

- GitHub activity: 18 commits on new; 9 merged PRs (#50–#58).
- PR #56 merged ecosystem registry integration and request tracing; merge commit 9850f430e8648a4a26cf2983e0f21ea5389e6c6c.
- PR #57 merged Configuration server healthcheck alignment to /api/v1/health; merge commit d9acece96b8ed6e6ae228a35f4a6a8132d446b9b.
- PR #58 recorded owner-delegated approval for JARVIS telegram 2.26.22; merge commit a0ca4cb335b10cbaaf10be91aa5c7a5435196b4d at 17:26:27 IST.
- PRs #50–#55 also included branch/baseline synchronization. PR #53 change-control run 49023244041 failed because owner-authorized-promotion was absent and the PR body was incomplete.
- No open issues or PRs remain in the current snapshot.

## CI evidence

- Platform CI run 49106525854 — PASS on code head a0ca4cb335b10cbaaf10be91aa5c7a5435196b4d. Core/web tests, dependency approvals, digest-pinned image checks, migrations, backup/restore, identity realm tests, deployment-file validation, employee E2E, static analysis and backend tests passed.
- Cross-repository policy CI run 49106525839 — PASS; cross-project policy checks passed after the JARVIS Telegram dependency approval was recorded.
- Live Keycloak run 49023243822 — PASS on earlier new-head 246625de6193790cbb576714562eca090402aaba. The live job tested TOTP valid/expired/wrong/replayed cases, recovery/reset/brute force, real PKCE clients and backend JWT validation. This does not prove Google Authenticator on a physical managed device.
- Reporting-window Actions query: 44 runs, 35 success and 9 failure. Earlier failures include change-control failures on promotion PRs; current new-head Platform and policy runs pass.

## Current-state snapshot

- Repository: public, unarchived; default branch main.
- Standard branches present: fix, test, new, dev, main.
- Branch heads at code-evidence snapshot before this documentation-only update: main 81056f1da27f759ac80bcfbb77b5bc3cd38abdc7; dev 46e2a900d314e13c584e81189dfa2648bcd4018b; new a0ca4cb335b10cbaaf10be91aa5c7a5435196b4d; fix and test both e220fa1083e03c767da3053fdbe81981874923b9.
- Open issues: 0. Open PRs: 0. GitHub releases: none.
- Detailed branch rules/review enforcement: NOT VERIFIED.
- Jenkins execution: NOT VERIFIED; no connected Jenkins evidence.
- No deployment or release recorded.

## Highest-impact remaining work

1. Test Google Authenticator-compatible TOTP enrollment and approval on a physical device and real managed endpoint.
2. Verify global protection fail-closed behavior before the workstation becomes usable.
3. Test approved application portal install/update/deny behavior on enrolled endpoints.
4. Complete policy drift, approval, audit history and rollback acceptance.
5. Add monitoring, compliance evidence and staged enterprise rollout controls.

Owner-controlled branch promotion timing is not a blocker. Paid Nexus integration remains intentionally paused and is not a blocker. No promotion, merge, deployment, setting change or implementation change was performed by this monitoring update.


## Monitoring addendum — 2026-12-15

**Previous-day window:** 2026-12-14 00:00–23:59 Asia/Kolkata. PR #59 (`fix-vercel-config` → `new`) added the static platform Vercel redirect to `/admin/` and security headers in commit `87fa5e320c14d69f9913eba202ef3ced34efbe5b` at 22:16 IST. Platform CI run 49339136128, Organization Policy CI 49339136117 and Organization gates 49339136785 all passed. No other qualifying commit, merge, issue change or deployment was found.

**Current-state snapshot (2026-12-15 08:17 IST):** PR #59 remains open; The application-code evidence head remains `7d457d25e2916635fd0c585fb36d439dcc317ca3`; the `new` branch subsequently advanced only through documentation-only monitoring commits. Progress remains 54.2% with unchanged epic states. The Vercel config is not a deployed managed endpoint; physical Google Authenticator, fail-closed workstation enforcement, app restrictions and production rollout remain NOT VERIFIED.

## Monitoring addendum — 2026-12-16

**Reporting window:** 2026-12-15 00:00–23:59 Asia/Kolkata. Five documentation-only commits advanced `new` to `3c2333f23ae9741b0a892b96b10a0c066742a4cf`; comparison confirms only the four authoritative Markdown tracking files changed. Organization Policy CI run 49450554679 passed at 08:23–08:24 IST, including Configuration unit tests and cross-repository policy checks. No endpoint implementation, PR change, issue update or merge occurred.

PR #59 remains open in the current snapshot but was created on 2026-12-14 and was not updated during this reporting window. Its earlier Platform CI 49339136128, Organization Policy CI 49339136117 and Organization gates 49339136785 passed outside this reporting window. The 54.2% score and six epic states remain unchanged.

**Current-state snapshot (2026-12-16 08:50 IST):** No GitHub release or deployment is recorded. Physical Google Authenticator enrollment, fail-closed workstation protection, managed-app restrictions, policy drift/rollback and enterprise rollout remain NOT VERIFIED. Jenkins and detailed branch-rule enforcement remain NOT VERIFIED.


## Monitoring addendum — 2026-12-19 (reporting window 2026-12-18)

- Previous-day activity: PR #60 (`new → dev`) opened at 23:58 IST; no commit, issue change, merge or release occurred within 2026-12-18. Platform CI #39 / run 50360759641 and Organization Policy CI #204 / run 50360759682 passed; Organization gates #64 / run 50360760610 failed for missing owner authorization/body sections. PR #60 merged on 2026-12-19 at 00:46 IST, outside the reporting window.
- Current snapshot: PR #61 (`dev → main`) was created at 01:06 IST and merged at 01:32 IST; Organization gates #65 / run 50373072640 failed, and its current labels are empty. On dev SHA `b674c476`, Platform CI #40 / run 50373071943 and Organization Policy CI #205 / run 50373072082 passed. Main SHA `fbe35795` has no Actions run on that exact commit.
- Vercel preview `dpl_Fz2FyfProERhmnUhE6kSxUvRGzCk` is READY on dev at 00:46 IST; production `dpl_6i5E8pYJGYAbwiRKuh1Bf42RLAWM` is READY on main at 01:32 IST. This is a static admin UI redirecting `/` to `/admin/`, not evidence of managed-endpoint enforcement. The build warns that package `engines.node >=24` can auto-upgrade; pin an explicit supported major before release.
- Overall remains 54.2%. Physical Google Authenticator/device flow, fail-closed workstation protection, approved app restrictions, policy drift/rollback, monitoring, staged endpoint rollout and owner release approval remain NOT VERIFIED. PR #60/#61 promotions had no owner label and failed gates; detailed classic branch rules remain NOT VERIFIED.

## Documentation sync — 2026-12-19

Documentation was checked against the code on `new` after the owner lifted the documentation freeze. Progress (54.2%) and epic states are unchanged.

- The latest application-code change on `new` is PR #59 (`platform/web/vercel.json`), merged on 2026-12-17 at 01:53 IST as `326f8f6`. Commits after it are documentation-only. The 2026-12-15 and 2026-12-16 addenda describe PR #59 as open; that was true when written.
- `README.md`, `deploy/README.md` and `docs/ARCHITECTURE-endpoint.md`, removed during the freeze, are restored and updated to the current code (commands, environment variables, ports, endpoints, CI workflows). `platform/contracts/architecture.v1.json` remains the authoritative architecture record.
- The repository has no Jenkinsfile; "Jenkins execution NOT VERIFIED" refers to the organization-level Jenkins setup, not a pipeline defined here.
- Runtime versions differ: `platform/package.json` declares `engines.node >=24` and CI uses Node 24, but `platform/server/Dockerfile` builds on `node:22.23.5-alpine`. This is recorded here and not yet resolved.


## Organization-wide documentation sync — 2027-01-02
**Repository:** `ASAA1229/Configuration`  
**Default branch:** `main`  
**Latest observed main commit:** `6b82dead` (latest commit date 2026-12-30).  
**Review basis:** GitHub default-branch commit history, open pull requests and open issues queried 2027-01-02.

- No open pull requests or open issues were returned by the GitHub API at this review.
- Latest main commit includes production-safety work (encrypted backups, truthful security flags and live checks). Treat this as merged code evidence, not proof of every production control being operational; retain the existing live identity, policy and security acceptance gates until current run evidence confirms them.

**Status interpretation:** Open pull requests are proposed work, not merged implementation. No epic state, completion score or release state is upgraded by this sync alone. Preserve existing feature and test evidence; re-evaluate each epic only when its acceptance criteria have new merged and verified evidence.