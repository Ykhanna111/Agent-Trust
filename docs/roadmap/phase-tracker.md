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
INDEPENDENT RE-AUDIT PENDING` and `IMPLEMENTATION REPORTED COMPLETE;
INDEPENDENT ACCEPTANCE PENDING` record evidence without acceptance;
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
| Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails      | IN PROGRESS                                                         | Tasks 01–05 accepted; 06.1 architecture review complete and approved scope recorded, with detailed security/database/operations sign-offs outstanding; 06.2 helper implementation independently reviewed, accepted with follow-up; 06.3 policy-create persistence implementation reported complete, independent acceptance pending; 06.4 and 06.5 not started. Tenant creation remains hard-disabled.                                                                                                                                                                               |
| Phase 1.7 — Security Core Integration Verification & Release Readiness | IN PROGRESS; ACCEPTANCE BLOCKED                                     | Complete integration and P0 evidence review, including the Phase 1 SEC-AGENT-003 grant foundation and retained SEC-PLAT-001 account-scoped production gate. Preserve the approved Phase 1/Phase 2 SEC-AGENT-003 split and SEC-TEST-001 Phase 1.4/Phase 6 dual mapping; other P0 evidence gaps remain. See the [Phase 1 plan](phase-1-security-core-plan.md).                                                                                                                                                                                                                        |

## Phase 1.6 task status

| Task                                                                 | Status                                                           | Evidence / dependency                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------------------------------------------------- | ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 01 Tenant-scoped policy summary query and pagination                 | ACCEPTED                                                         | Existing summary query and protected API tests.                                                                                                                                                                                                                                                                                                                                                                                  |
| 02 Protected policy collection API                                   | ACCEPTED                                                         | Existing protected collection route and tests.                                                                                                                                                                                                                                                                                                                                                                                   |
| 03 Protected policy detail API                                       | ACCEPTED                                                         | Existing detail route and tests.                                                                                                                                                                                                                                                                                                                                                                                                 |
| 04 Version history and version detail APIs                           | ACCEPTED                                                         | Existing version APIs and tests.                                                                                                                                                                                                                                                                                                                                                                                                 |
| 05 Lifecycle event history API                                       | ACCEPTED                                                         | Existing lifecycle-event API and tests.                                                                                                                                                                                                                                                                                                                                                                                          |
| 06.1 Idempotency architecture and security decision review           | ARCHITECTURE REVIEW COMPLETE; DETAILED SIGN-OFFS PENDING         | Product-owner approved policy-create-only architecture recorded in [ADR-0006](../architecture/decisions/ADR-0006-durable-api-idempotency.md) on 2026-12-05. Exact role grants need database/platform review; secret custody, rotation, backup, capacity and timeout require security/operations/load-test sign-off.                                                                                                              |
| 06.2 Secure idempotency keys, strict JSON, canonicalization and HMAC | IMPLEMENTATION REPORTED COMPLETE; AUDIT ACCEPTED WITH FOLLOW-UP  | Independent review accepted helper implementation with follow-up: actual HTTP duplicate-header extraction and production digest-verification use await route integration; no policy mutation route is included.                                                                                                                                                                                                                  |
| 06.3 PostgreSQL idempotency persistence                              | IMPLEMENTATION REPORTED COMPLETE; INDEPENDENT ACCEPTANCE PENDING | Policy-create-only migration `0008`, repository transaction operations, forced RLS, integrity constraints, and real PostgreSQL integration evidence are present. 27 PostgreSQL integration tests passed. The error-classification re-audit accepted with follow-up; formal task acceptance, production grants and security/operations/capacity sign-offs remain pending; no HTTP create route or replay integration is included. |
| 06.4 Transaction atomicity and concurrency                           | NOT STARTED                                                      | Depends on 06.3; implement only policy-create atomicity, current-authorization replay, and configurable bounded wait with explicit in-progress conflict under accepted ADR-0006 scope.                                                                                                                                                                                                                                           |
| 06.5 Integration tests and final acceptance                          | NOT STARTED                                                      | Depends on both 06.3 and 06.4 implementation and real PostgreSQL/concurrency evidence; independent acceptance remains required.                                                                                                                                                                                                                                                                                                  |

## Current execution checkpoint

- Tenant self-service API: hard-disabled; authenticated requests receive
  `403 TENANT_CREATION_DISABLED`. This is not a configured admission guard.
- Independent Task 06.2 HMAC boundary review found no blocking defect.
  Focused HMAC/canonicalization helper tests passed (23 tests); malformed
  digest probes were rejected and exact current/historical key lookup failed
  closed when a key was absent. The independent audit accepted the helper
  implementation with follow-up; route-level header handling/use remains
  unverified.
- Migration `0008_policy_create_idempotency.sql`, repository transaction
  persistence operations, forced RLS, and restricted-role configuration were
  exercised against isolated PostgreSQL 17: `pnpm test:integration` passed
  all 27 tests. Full `pnpm test` passed all 143 tests with no PostgreSQL tests
  skipped.
- Repository and API typechecks, workspace `pnpm typecheck`, `pnpm lint`,
  and `pnpm build` passed. Final formatting and Git whitespace checks are
  rerun after these documentation updates.
- Task 06.3 remains pending independent acceptance. No HTTP mutation route,
  replay behavior, or full concurrency/wait handling was implemented.
  Tasks 06.4 and 06.5 remain NOT STARTED. No files were staged, committed, or
  pushed.
- Local HEAD remains `405d601bb2cb2f466a925d7fbe992ba22b0ea429`; branch `main`
  is ahead of `origin/main` by the two pre-existing commits. No new local commit
  or remote push was created.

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
