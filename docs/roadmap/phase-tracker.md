# Development phase tracker

Statuses reflect the repository as it exists today. A phase is not marked
complete until its scope is implemented and verified.

See the [Phase 1 execution and acceptance plan](phase-1-security-core-plan.md)
for objectives, dependencies, evidence requirements, security traceability,
and the Phase 1 exit checklist.
See the [Phase 1 blocker resolution and product-owner decision packet](phase-1-blocker-decision-packet.md)
for product-owner decisions approved on 2026-12-05, remaining operational
sign-offs, P0 dispositions, and the approval-gated execution sequence.

Status labels distinguish implementation evidence from approval and review:
`ACCEPTED` is accepted scope; `ARCHITECTURE REVIEW COMPLETE; DETAILED
SIGN-OFFS PENDING` means approved architecture scope is recorded but
implementation/operational review remains; `IMPLEMENTATION REPORTED COMPLETE;
AUDIT ACCEPTED WITH FOLLOW-UP` records an independent audit disposition while
retaining its open follow-ups; `IMPLEMENTATION REPORTED COMPLETE;
INDEPENDENT REVIEW PENDING` records evidence without acceptance;
`IMPLEMENTATION BLOCKED BY DECISIONS` means work must wait for authorized
decisions; `NOT STARTED` means no implementation claim is made.

## Phase 0 subtask status

| Subtask                                                 | Status   | Evidence / boundary                                                                                                                                                                                                                                                           |
| ------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Phase 0.1 — Repository foundation and engineering setup | ACCEPTED | Repository and engineering foundation accepted. This is not a production security implementation.                                                                                                                                                                             |
| Phase 0.2 — Security threat model and requirements      | ACCEPTED | [Threat model](../security/threat-model.md), [requirements](../security/security-requirements.md), and [risk register](../security/security-risk-register.md) accepted as Phase 0 artifacts. Acceptance does not imply that documented risks are mitigated by implementation. |

## Phase 1 subtask status

| Subtask                                                                | Status                                                              | Evidence / boundary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Phase 1.1 — Policy domain model and deterministic evaluation engine    | COMPLETE                                                            | Pure evaluator, strict schemas, tests, and [policy-engine-v1 documentation](../architecture/policy-engine-v1.md) are present. No runtime enforcement exists.                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Phase 1.2 — Policy lifecycle and trusted policy management             | DOMAIN FOUNDATION COMPLETE; production controls pending             | Separate management package, lifecycle state/version model, authorization and repository ports, test-only atomic in-memory adapter, projection, and lifecycle tests were established. PostgreSQL persistence is covered by Phase 1.3. See [policy-lifecycle-v1](../architecture/policy-lifecycle-v1.md).                                                                                                                                                                                                                                                                            |
| Phase 1.3 — PostgreSQL persistence adapter and transactional integrity | PERSISTENCE FOUNDATION COMPLETE; identity foundation added in 1.4   | `@agenttrust/policy-postgres`, SQL migration tracking/constraints, forced RLS, atomic event triggers, and real PostgreSQL integration tests are present. Phase 1.4 adds identity and membership tables; production operations, external provider configuration, and runtime enforcement remain out of scope. See [policy-postgres-v1](../architecture/policy-postgres-v1.md).                                                                                                                                                                                                       |
| Phase 1.4 — Trusted identity, tenant membership, and authorization     | IDENTITY FOUNDATION COMPLETE; provider and product controls pending | `@agenttrust/identity` verifies configured OIDC access tokens, maps exact issuer/subject identities, and resolves database-backed memberships. Protected `/v1/me` and transaction-bound policy membership authorization have unit and real PostgreSQL integration coverage. Phase 1.4 itself does not configure a provider or membership provisioning; Phase 1.5 later adds tenant/membership routes. Policy mutation API, MFA/session service, and runtime enforcement remain absent. See [identity-tenant-authorization-v1](../architecture/identity-tenant-authorization-v1.md). |
| Phase 1.5 — Tenant onboarding and membership provisioning              | ONBOARDING FOUNDATION IMPLEMENTED; SELF-SERVICE CREATION DISABLED   | The repository transaction supports tenant/initial-owner creation; the public creation route is hard-disabled pending approved admission controls. Protected tenant/membership routes, role matrices, lifecycle transitions, PostgreSQL events and RLS remain implemented. Invitations and UI are absent.                                                                                                                                                                                                                                                                           |
| Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails      | IN PROGRESS                                                         | Tasks 01–05 accepted; 06.1 architecture review complete with detailed sign-offs outstanding; 06.2 independent audit is ACCEPTED WITH FOLLOW-UP; 06.3 independent audit disposition is Accept with Follow-up; 06.4 independent audit accepted with follow-up on 2026-12-11; 06.5 evidence complete with recommendation ACCEPT WITH FOLLOW-UP. Tenant creation remains hard-disabled.                                                                                                                                                                                                         |
| Phase 1.7 — Security Core Integration Verification & Release Readiness | IN PROGRESS; ACCEPTANCE BLOCKED                                     | Complete integration and P0 evidence review, including the Phase 1 SEC-AGENT-003 grant foundation and retained SEC-PLAT-001 account-scoped production gate. Preserve the approved Phase 1/Phase 2 SEC-AGENT-003 split and SEC-TEST-001 Phase 1.4/Phase 6 dual mapping; other P0 evidence gaps remain. See the [Phase 1 plan](phase-1-security-core-plan.md).                                                                                                                                                                                                                        |

## Phase 1.6 task status

| Task                                                                 | Status                                                          | Evidence / dependency                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| -------------------------------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 01 Tenant-scoped policy summary query and pagination                 | ACCEPTED                                                        | Existing summary query and protected API tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 02 Protected policy collection API                                   | ACCEPTED                                                        | Existing protected collection route and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 03 Protected policy detail API                                       | ACCEPTED                                                        | Existing detail route and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 04 Version history and version detail APIs                           | ACCEPTED                                                        | Existing version APIs and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 05 Lifecycle event history API                                       | ACCEPTED                                                        | Existing lifecycle-event API and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 06.1 Idempotency architecture and security decision review           | ARCHITECTURE REVIEW COMPLETE; DETAILED SIGN-OFFS PENDING        | Product-owner approved policy-create-only architecture recorded in [ADR-0006](../architecture/decisions/ADR-0006-durable-api-idempotency.md) on 2026-12-05. Exact role grants need database/platform review; secret custody, rotation, backup, capacity and timeout require security/operations/load-test sign-off.                                                                                                                                                                                                                            |
| 06.2 Secure idempotency keys, strict JSON, canonicalization and HMAC | ACCEPTED WITH FOLLOW-UP | Independent final audit returned ACCEPT WITH FOLLOW-UP. The 57-test focused independent rerun passed across four helper/API test files: `idempotency.test.ts`, `hmac-key-ring.test.ts`, `request-json.test.ts`, and `app.test.ts`. Route-level integration findings were resolved. Earlier PostgreSQL 17.12 implementation-run evidence from Task 06.5 remains 37 integration tests and 165 full-suite tests passed; those tests were not rerun during this independent review because database credentials and variables were unavailable. Operational and compatibility follow-ups remain listed in the checkpoint below. |
| 06.3 PostgreSQL idempotency persistence                              | IMPLEMENTATION REPORTED COMPLETE; AUDIT ACCEPTED WITH FOLLOW-UP | Independent audit disposition: Accept with Follow-up. Original persistence evidence: migration `0008`, repository transaction operations, forced RLS, constraints, and 27 PostgreSQL integration tests. Outstanding follow-ups remain: exact named-constraint assertions; statement-timeout regression; feasible engine-generated serialization/deadlock verification; production role/grant/inheritance review; HMAC custody/rotation and historical-key retention; backup/recovery; monitoring/capacity; and load-tested wait configuration. |
| 06.4 Transaction atomicity and concurrency                           | ACCEPTED WITH FOLLOW-UP                                         | Independent audit verdict formally recorded on 2026-12-11. Implementation-run validation: PostgreSQL 17.12; diagnostic tests 4 passed; integration 35 passed/0 skipped; full suite 161 passed/0 skipped across 16 files; format, lint, typecheck, build, and diff checks passed. Reviewer-rerun evidence is separate: 71 non-database tests passed across 5 files. LOW follow-up: `ProcessInterrupts` is an internal diagnostic; revalidate across PostgreSQL 17 minor versions and future image upgrades; unexpected values fail closed.      |
| 06.5 Integration tests and final acceptance                          | EVIDENCE COMPLETE; RECOMMENDATION: ACCEPT WITH FOLLOW-UP        | Final-tree run on PostgreSQL 17.12: 37 integration tests and 165 full-suite tests passed, zero skipped; 4 timeout diagnostics and 34 focused API/identity tests passed. The focused PostgreSQL role/semantic-validation selection passed 2 tests (35 deselected by filter). Format, lint, typecheck, build, and diff checks passed. Keep Phase 1.6 IN PROGRESS; mutation routes and external P0/operational gates remain outstanding.                                                                                                          |

## Current execution checkpoint

- Tenant self-service API: hard-disabled; authenticated requests receive
  `403 TENANT_CREATION_DISABLED`. This is not a configured admission guard.
- Task 06.2 is **ACCEPTED WITH FOLLOW-UP**. The independent final audit reran
  57 focused helper/API tests across `idempotency.test.ts`,
  `hmac-key-ring.test.ts`, `request-json.test.ts`, and `app.test.ts`; all 57
  passed. Route-level integration findings were resolved. The earlier
  PostgreSQL 17.12 Task 06.5 implementation-run evidence remains 37 integration
  tests and 165 full-suite tests passed, zero skipped. That PostgreSQL-backed
  and full-suite evidence was not rerun during this independent review because
  database credentials and variables were unavailable.
- Open Task 06.2 follow-ups remain: HMAC secret custody, rotation, recovery and
  historical-key retention; production database/key configuration review and
  specialist sign-offs; backup/recovery arrangements; monitoring, alert
  thresholds and capacity review; load-tested approval of the bounded
  reservation wait; and PostgreSQL 17 `ProcessInterrupts` compatibility across
  supported minor versions and future image upgrades.
- Task 06.3 independent audit disposition is Accept with Follow-up. Preserve
  the original isolated PostgreSQL 17 evidence (27 tests) and all remaining
  follow-ups listed in the task table above.
- Task 06.4 was formally recorded as ACCEPT WITH FOLLOW-UP on 2026-12-11.
  Implementation-run evidence:
  PostgreSQL 17.12; 4 diagnostic tests; 35 integration tests with zero skipped;
  and 161 full-suite tests across 16 files with zero skipped. Format, lint,
  typecheck, build, and diff checks passed. The reviewer separately reran 71
  non-database tests across 5 files; those are not PostgreSQL-backed evidence.
- The LOW Task 06.4 compatibility follow-up remains: `ProcessInterrupts` is an
  internal PostgreSQL diagnostic. Revalidate it across supported PostgreSQL 17
  minor versions and future `postgres:17-alpine` image upgrades; unknown values
  continue to fail closed. Synthetic SQLSTATE checks are not evidence of
  engine-generated deadlocks or serialization failures.
- Task 06.5 integration evidence is complete; recommendation is ACCEPT WITH
  FOLLOW-UP. Other policy mutation routes remain unimplemented, and external
  identity, operational, and Phase 1.7 P0 gates remain open.
- Phase 1.6 and Phase 1 remain IN PROGRESS; Phase 1.7 remains IN PROGRESS;
  ACCEPTANCE BLOCKED. No Phase 1 completion, production release readiness,
  runtime enforcement, tenant self-service, or Phase 2 behavior is claimed.
- Checkpoint HEAD is `3e7e14a6c6dee798bbcfbebba09cfee4153b58ea` on `main`,
  three commits ahead of `origin/main`; this implementation is uncommitted.

| Phase    | Name                                       | Status      |
| -------- | ------------------------------------------ | ----------- |
| Phase 0  | Product & Engineering Foundation           | ACCEPTED    |
| Phase 1  | Security Core & Policy Engine              | IN PROGRESS |
| Phase 2  | Developer Experience & Runtime Integration | NOT STARTED |
| Phase 3  | Agent Inventory, Evidence & Assessment     | NOT STARTED |
| Phase 4  | Audit, Monitoring & Approval Workflows     | NOT STARTED |
| Phase 5  | Attack Lab & Security Benchmark            | NOT STARTED |
| Phase 6  | Web Console & SaaS Control Plane           | NOT STARTED |
| Phase 7  | Commercial Developer Release               | NOT STARTED |
| Phase 8  | Team & Business Governance                 | NOT STARTED |
| Phase 9  | Enterprise Capabilities                    | NOT STARTED |
| Phase 10 | Production Hardening & Scale               | NOT STARTED |
| Phase 11 | Growth & Ecosystem Expansion               | NOT STARTED |

Phase 2 remains **NOT STARTED**. It owns SEC-AGENT-003 runtime enforcement
arising from the approved Phase 1 grant-foundation/Phase 2 execution-enforcement
split; no agent execution capability may be advertised or enabled before Phase
2 acceptance. Phase 7 remains **NOT STARTED** and has a commercial-release
dependency: minimum resource-consumption controls must be implemented and
accepted before commercial release. SEC-PLAT-010 remains assigned to Phase 10;
this Phase 7 dependency does not reassign the wider resource-governance and
scale-hardening work. The tenant-creation hard-disable satisfies neither
requirement.
