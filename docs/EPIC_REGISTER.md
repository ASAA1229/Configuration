# Configuration Epic Register

**Assessment:** 2026-12-12 08:36 IST · **Branch:** `new` · **Head:** `49b4af29ad80338748ecc3707e538d1181b0f025`

| ID | Epic | Priority | Status | Current evidence / remaining acceptance |
|---|---|---|---|---|
| CFG-E01 | Configuration schemas and environment profiles | High | VERIFIED COMPLETE | Current core tests passed environment/schema contract cases; full platform/release acceptance remains separate. |
| CFG-E02 | Dependency approval and inventory governance | High | BLOCKED | Dependency approval fails for new pinned Node 22.23.5 Alpine image; approval record conflict; Docker Desktop and Keycloak approval references missing. |
| CFG-E03 | Secret references and safe configuration handling | High | IMPLEMENTED BUT NOT VERIFIED | Static unsafe-pattern and hard-coded-secret checks passed; current secret-reference policy check did not complete. |
| CFG-E04 | Data locality and configuration drift controls | High | IMPLEMENTED BUT NOT VERIFIED | Loopback-bind/image classification tests passed; current cross-repository locality/drift checks skipped after policy unit-test failure. |
| CFG-E05 | Central identity and SSO configuration | High | PARTIALLY COMPLETE | Identity realm/TOTP-vector tests passed; live MFA, device enrollment, recovery and endpoint runtime acceptance not verified. |
| CFG-E06 | Audit history, diagnostics and policy evidence | Medium | BLOCKED | Required `docs/ARCHITECTURE-endpoint.md` is absent; architecture contract test fails at `existsSync(p)`; ledger and cross-repository policy checks skipped. |

## Scoring

VERIFIED COMPLETE 1.00; IMPLEMENTED BUT NOT VERIFIED 0.75; PARTIALLY COMPLETE 0.50; NOT STARTED 0.00; BLOCKED 0.00. Current score: (1 + 2×0.75 + 0.50) / 6 = **50.0%**.

## Current workflow references

- Platform CI [48879073593](https://github.com/ASAA1229/Configuration/actions/runs/48879073593); dependency approval job 150315501959 failed.
- Organization Policy CI [48879073591](https://github.com/ASAA1229/Configuration/actions/runs/48879073591); unit test job 150315501828 failed one architecture-document contract test.

Owner approval and policy reconciliation must precede a new policy pass. Do not silently refresh snapshots, auto-approve dependencies or weaken immutable image pins.
