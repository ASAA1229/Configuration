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
