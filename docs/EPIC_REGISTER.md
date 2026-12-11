# Configuration — Epic Register

**Updated:** 2026-11-27  
**Rule:** preserve evidence; do not infer completion from the presence of files alone.

| Epic | Scope | Priority | Current evidence/status |
|---|---|---|---|
| CFG-E01 | Configuration schemas and environment profiles | High | Environment JSON profiles and validation tooling exist; full current acceptance not assessed here. |
| CFG-E02 | Dependency approval and inventory governance | High | 2026-11-25 policy evidence reported 197 approved / 197 current, zero removed. |
| CFG-E03 | Secret references and safe configuration handling | High | Secret-reference checks and examples exist; current policy gate reported passing 2026-11-25. |
| CFG-E04 | Data locality and configuration drift controls | High | Locality and drift checks exist; current policy gate reported passing 2026-11-25. |
| CFG-E05 | Central identity and SSO configuration | High | Identity realm, local scripts and compose assets exist; full provider/device acceptance remains unverified. |
| CFG-E06 | Audit history, diagnostics and policy evidence | Medium | Policy history, reports and diagnostics assets exist; end-to-end operational review remains unverified. |

## Constraints

- Local-first and zero-cost until investment.
- Repository remains public; no secrets or sensitive values in source control.
- Optional SSO providers must remain disabled until individually configured and approved.
- Existing implementation is preserved; this register does not authorize code changes or provider activation.

Current monitoring reference — 2026-12-02: project progress estimate 50.0%; Platform CI and Organization Policy CI failed at dependency approval on new; the other listed platform jobs passed. Do not weaken dependency policy. See [EPIC_STATUS](EPIC_STATUS.md), [PROJECT_STATUS](PROJECT_STATUS.md), [PENDING_WORK_REGISTER](PENDING_WORK_REGISTER.md), and the [organization monitoring report](https://github.com/ASAA1229/organization/blob/new/reports/ORGANIZATION_MONITORING_2026-12-02.md).

## Monitoring reference — 2026-12-07

Weighted workstream progress remains **50.0%** (six partial/asset-present × 0.50). Final documentation-only `new` head before this register refresh: `066804cbd632682dbacaa2c040868128b2275940`; Organization Policy CI run [47742943294](https://github.com/ASAA1229/Configuration/actions/runs/47742943294) failed dependency approval. Three dependency approvals await owner decisions; one approval record conflicts; two references are missing; the ASAA image occurrence count is 5 versus 4 in the snapshot; three unrecorded-change warnings remain. Platform CI is **NOT TESTED**. No workstream classification changed. See [EPIC_STATUS](EPIC_STATUS.md), [PROJECT_STATUS](PROJECT_STATUS.md), [PENDING_WORK_REGISTER](PENDING_WORK_REGISTER.md) and [RELEASE_READINESS](RELEASE_READINESS.md). Release remains NO-GO / POLICY GATE NOT PASSED.

## Monitoring reconciliation — 2026-12-11 08:16 IST

**Current branch:** `new`  
**Exact current head:** `2f79bbbac75458205502816ccdc0484d9619c2e6` (2026-12-07 03:34:54 UTC; `docs(epics): refresh monitoring reference 2026-12-07`).

**Exact-head Organization Policy CI:** [Run 47743360768](https://github.com/ASAA1229/Configuration/actions/runs/47743360768) completed **FAILURE**. Cross-repository policy job 146379474915:
- Configuration unit tests: **PASS**.
- Data locality: **PASS**; secret references: **PASS**; drift check: **PASS**; ledger chain intact (17 entries).
- Dependency approval: **FAIL** — three new items await owner decisions: pinned `node:22.23.5-alpine` image (REQ-20261130-0CF59599), `playwright-core 1.65.1` (REQ-20261201-3CE4C70B), and `@vscode/test-electron 2.5.2` (REQ-20261130-4F2ACBBF).
- Approval `APPROVAL-2026-11-20-001` conflicts between approval files in `what` and `why`.
- Docker Desktop and Keycloak cite missing references `APR-INITIAL-DOCKER` and `APR-INITIAL-KEYCLOAK`.
- ASAA image occurrence count is 5 versus 4 in the approved snapshot.
- Three unrecorded-change warnings concern `policy/install-import-approvals.json`, `policy/approval-requests.json`, and `identity/realm/asaa-realm.json`.
- Platform CI on this exact head: **NOT TESTED**.

**Weighted workstream progress remains 50.0%**: six partial/asset-present workstreams × 0.50, divided by six; none is counted complete. Policy failure is a release gate, not a reason to inflate or erase implementation progress. **Release remains NO-GO / POLICY GATE NOT PASSED.**

Branch comparison `main` → `new`: `new` is 104 commits ahead and 3 behind; `main` head `8e90c01cda16ca77edcb563540c45d87b1806c02`; `new` head `2f79bbbac75458205502816ccdc0484d9619c2e6`. No merge or promotion was performed.

Remaining work: obtain owner decisions for the three new dependency approvals; reconcile the conflicting approval and missing Docker/Keycloak references; reconcile the ASAA image occurrence change and record the three ledger changes; rerun Organization Policy CI and Platform CI after authorized reconciliation; complete endpoint/device enrollment, Google Authenticator/TOTP recovery, signed policy distribution, package provenance/install/update/rollback, audit, backup/restore and operational acceptance. Do not auto-approve dependencies, weaken immutable image pins or silently refresh the approved snapshot. Branch-promotion timing is owner-controlled; paid Nexus remains intentionally paused and is not a blocker.

This monitoring reconciliation is documentation-only. No source, configuration, script, workflow, test, dependency, secret or other implementation file was modified by this update.

## Cross-repository dependency approval update — 2026-12-11 08:16 IST

The documentation-only candidate head `b40a48ea84f3049c18d739d14767f3a02e4ee0ce` was checked by [Organization Policy CI run 48701565291](https://github.com/ASAA1229/Configuration/actions/runs/48701565291), which completed **FAILURE** in cross-repository policy job 149702182233. Configuration unit tests passed; data locality, secret references and drift check passed; ledger chain remains intact (17 entries). Dependency approval failed with five items:
- New pinned `node:22.23.5-alpine` image (REQ-20261130-0CF59599).
- New `playwright-core 1.65.1` (REQ-20261201-3CE4C70B).
- New JARVIS `@types/pg ^8.23.1`.
- New `@vscode/test-electron 2.5.2` (REQ-20261130-4F2ACBBF).
- JARVIS `mongodb` dependency specification differs from the approved spec.

Additional findings: approval `APPROVAL-2026-11-20-001` conflicts in `what` and `why`; Docker Desktop and Keycloak approval references are missing; ASAA image occurrence count is 5 vs 4 in the approved snapshot; three unrecorded-change warnings remain for approvals, requests and identity realm. These findings require owner/governance reconciliation; no auto-approval is implied. Platform CI on this head is **NOT TESTED**.

The JARVIS PostgreSQL increment introduced the new `@types/pg` dependency and changed MongoDB's declared version; this is recorded as a cross-repository policy change, not approved by the failing workflow. Configuration remains **50.0%** (six partial workstreams / six); release remains **NO-GO / POLICY GATE NOT PASSED**.

Branch-promotion timing remains owner-controlled; paid Nexus remains intentionally paused and is not a blocker. No policy, source, configuration, script, workflow, test, dependency or secret was changed by this monitoring update.

## Final documentation-head policy poll — 2026-12-11 08:16 IST

The final documentation-only head at this poll is `671e4190625a4b124be75d7d0d5e2eccca1f4c7a`. [Organization Policy CI run 48702006883](https://github.com/ASAA1229/Configuration/actions/runs/48702006883) completed **FAILURE** in cross-repository policy job 149703667170. Configuration unit tests, data-locality, secret-reference and drift checks passed; the 17-entry ledger chain is intact. Dependency approval remains failed with five items: new pinned Node 22.23.5 Alpine image, new `playwright-core 1.65.1`, new JARVIS `@types/pg ^8.23.1`, new `@vscode/test-electron 2.5.2`, and JARVIS MongoDB dependency specification changed from the approved spec. Approval `APPROVAL-2026-11-20-001` remains conflicting; Docker Desktop and Keycloak approval references are missing; ASAA image occurrence count remains 5 vs 4; three unrecorded-change warnings remain. Platform CI is **NOT TESTED**.

This confirms that the JARVIS PostgreSQL persistence increment introduced cross-repository dependencies/spec changes that have not been approved. Do not auto-approve or weaken policy. Configuration remains **50.0%** (six partial workstreams / six); release remains **NO-GO / POLICY GATE NOT PASSED**.

## Latest post-update policy result — 2026-12-11 08:16 IST

The latest documentation head `5126389f6b5dfb98fd4cae11db7456791b92aaf7` was checked by [Organization Policy CI run 48702308468](https://github.com/ASAA1229/Configuration/actions/runs/48702308468), which completed **FAILURE** in cross-repository policy job 149704701222. Configuration unit tests passed; dependency approval failed with the same five items, including JARVIS `@types/pg ^8.23.1` as a new dependency and the MongoDB specification change. Approval conflict, missing Docker/Keycloak references, ASAA image occurrence 5 vs 4 and unrecorded approval/request/realm changes remain. Platform CI is **NOT TESTED**. Progress remains 50.0%; release remains NO-GO / POLICY GATE NOT PASSED.

## Terminal documentation-head policy result — 2026-12-11 08:16 IST

Configuration documentation head `299b888536d90b5d7c55e8e9e13652fd39bafe24` completed [Organization Policy CI run 48702569041](https://github.com/ASAA1229/Configuration/actions/runs/48702569041) with **FAILURE** in policy job 149705558404. Unit tests and locality/secret-reference/drift checks passed, but dependency approval remains failed: new Node 22.23.5 Alpine image, `playwright-core 1.65.1`, JARVIS `@types/pg ^8.23.1`, `@vscode/test-electron 2.5.2`, and changed JARVIS MongoDB spec. Approval conflict, missing Docker/Keycloak references, ASAA image occurrence 5 vs 4 and unrecorded ledger warnings remain. Platform CI is NOT TESTED. Progress remains **50.0%**; release remains **NO-GO / POLICY GATE NOT PASSED**.
