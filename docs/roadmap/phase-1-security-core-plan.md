# Phase 1 — Security Core & Policy Engine

This document is the detailed execution and acceptance plan for Phase 1 of the
approved 12-phase roadmap. It does not change the master roadmap or claim that
planned work is complete. Subphase status reflects the repository at the
current consolidation checkpoint; acceptance criteria for unfinished work
require implementation and recorded test evidence.

## Phase 1 status

**IN PROGRESS.** Phases 1.1–1.5 have accepted implementation foundations with
the follow-ups and boundaries recorded below. Phase 1.6 is **IN PROGRESS**:
Tasks 01–05 (the protected, tenant-scoped policy read surface) are accepted.
Task 06.2's independent final audit is **ACCEPTED WITH FOLLOW-UP**. The
independent rerun passed 57 focused helper/API tests across four test files;
the route-level integration findings are resolved. Earlier PostgreSQL 17.12
Task 06.5 implementation-run evidence remains 37 integration and 165 full-suite
tests passed, and was not rerun during this independent review because database
credentials and variables were unavailable. Task 06.3's
independent audit is also Accept with Follow-up; preserve its original 27-test
PostgreSQL evidence and outstanding follow-ups. Task 06.4's independent audit
returned Accept with Follow-up on 2026-12-11 and confirmed eligibility for
formal acceptance. Preserve the LOW `ProcessInterrupts` PostgreSQL 17
minor-version and future-image compatibility follow-up. Tenant self-service
creation is hard-disabled at the API boundary.
Other policy mutation routes, complete tenant/membership verification,
tenant-creation admission controls, and their outstanding operational
decisions remain outstanding. Task 06.5 final integration evidence is complete
with a recommendation of ACCEPT WITH FOLLOW-UP. Phase 1.7 is **IN PROGRESS;
ACCEPTANCE BLOCKED**. Phase 1 completion requires the exit review and evidence
in this plan; no subphase is production-ready merely
because a later subphase depends on it.

## Subphase inventory and dependency order

The required dependency chain is:

**1.1 → 1.2 → 1.3 → 1.4 → 1.5 → 1.6 → 1.7 → Phase 1 exit review**

Reuse accepted foundations at each step. This order does not waive known
follow-ups or release gates in an earlier subphase.

| Subphase | Official title                                             | Status                                                                                                                                                                                                                                      |
| -------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.1      | Policy domain model and deterministic evaluation engine    | COMPLETE                                                                                                                                                                                                                                    |
| 1.2      | Policy lifecycle and trusted policy management             | DOMAIN FOUNDATION COMPLETE; production controls pending                                                                                                                                                                                     |
| 1.3      | PostgreSQL persistence adapter and transactional integrity | PERSISTENCE FOUNDATION COMPLETE; identity foundation added in 1.4                                                                                                                                                                           |
| 1.4      | Trusted identity, tenant membership, and authorization     | IDENTITY FOUNDATION COMPLETE; provider and product controls pending                                                                                                                                                                         |
| 1.5      | Tenant onboarding and membership provisioning              | ONBOARDING FOUNDATION IMPLEMENTED; invitations and UI pending                                                                                                                                                                               |
| 1.6      | Protected Policy API & Tenant Provisioning Guardrails      | IN PROGRESS; 01–05 accepted; 06.1 scope approved with detailed sign-offs pending; 06.2 and 06.3 audits accepted with follow-up; 06.4 ACCEPTED WITH FOLLOW-UP (2026-12-11); 06.5 evidence complete with recommendation ACCEPT WITH FOLLOW-UP |
| 1.7      | Security Core Integration Verification & Release Readiness | IN PROGRESS; ACCEPTANCE BLOCKED                                                                                                                                                                                                             |

## Phase 1.1 — Policy domain model and deterministic evaluation engine

**Objective and boundary:** Provide strict, deterministic policy-document
validation and evaluation in `@agenttrust/policy-engine`. This is a pure
decision engine, not authentication, persistence, approval, or runtime
enforcement.

**Dependencies:** None within Phase 1.

**Deliverables and acceptance evidence:**

- Strict schemas reject unsupported fields, malformed rules, duplicate rule
  IDs, and unsafe unrestricted `ALLOW` rules.
- Evaluation is deterministic, tenant-bound at the input level, deny-overrides,
  approval-overrides-allow, and deny-by-default.
- Stable explanations/reason codes and matching-rule ordering are tested.
- Unit tests cover valid and invalid policies/requests, precedence, default
  denial, tenant mismatch, inactive policies, and ordering independence.
- Evidence: `packages/policy-engine/src/schema.ts`,
  `packages/policy-engine/src/evaluate.ts`, and package tests; see
  [policy-engine-v1](../architecture/policy-engine-v1.md) and
  [ADR-0002](../decisions/ADR-0002-policy-engine-v1.md).

**Known follow-ups:** An evaluation result is not an authorization token,
signature, replay defense, or enforcement mechanism. Action canonicalization,
decision freshness, and the execution boundary are outside this subphase.

## Phase 1.2 — Policy lifecycle and trusted policy management

**Objective and boundary:** Establish the management-domain lifecycle,
authorization/repository ports, policy version validation and transitions,
and atomic state/event contract, without coupling the evaluator to persistence
or infrastructure.

**Dependencies:** Phase 1.1.

**Deliverables and acceptance evidence:**

- Create and edit drafts; create monotonic versions; validate and publish;
  supersede, disable, and create rollback drafts without mutating history.
- Enforce tenant scope, distinct policy permissions, state transitions,
  optimistic revisions, and one-active-version behavior through the repository
  contract.
- Record bounded lifecycle events with mutations; fail operations when the
  repository cannot atomically persist state and events.
- Domain tests cover transitions, invalid input, authorization denials,
  conflicts, concurrent publication, and event-write failure.
- Evidence: `packages/policy-management/src/service.ts`,
  `packages/policy-management/src/ports.ts`, and
  `packages/policy-management/src/service.test.ts`; see
  [policy-lifecycle-v1](../architecture/policy-lifecycle-v1.md) and
  [ADR-0002](../architecture/decisions/ADR-0002-policy-management-boundary.md).

**Known follow-ups:** The test-only in-memory adapter is not production
persistence. Independent approval, cryptographic content integrity,
comprehensive audit, API exposure, and runtime enforcement are not delivered.

## Phase 1.3 — PostgreSQL persistence adapter and transactional integrity

**Objective and boundary:** Persist policy lifecycle aggregates and events
durably, enforce tenant and lifecycle invariants in PostgreSQL, and verify
transactional and concurrency behavior.

**Dependencies:** Phase 1.2.

**Deliverables and acceptance evidence:**

- Versioned forward-only migrations, tenant-scoped keys/queries and forced RLS.
- Immutable published definitions, monotonic version/revision constraints,
  one-active-version constraint, and atomic state/event writes.
- Integration tests use the restricted non-owner application role and real
  PostgreSQL connections to verify isolation, races, failures, and transaction
  context cleanup.
- Evidence: `packages/policy-postgres/src/repository.ts`,
  `packages/policy-postgres/migrations/`, and
  `packages/policy-postgres/integration/policy-postgres.test.ts`; see
  [policy-postgres-v1](../architecture/policy-postgres-v1.md) and
  [ADR-0003](../architecture/decisions/ADR-0003-postgresql-policy-persistence.md).

**Known follow-ups:** RLS context is set by the application and is defense in
depth, not authentication. Production role/credential provisioning, TLS,
backups, retention, recovery, monitoring, and privileged-operator integrity
are not established.

## Phase 1.4 — Trusted identity, tenant membership, and authorization

**Objective and boundary:** Verify configured external OIDC access tokens,
resolve exact issuer/subject identities, read database-backed memberships,
and perform policy authorization against current membership in the same
transaction as a policy operation.

**Dependencies:** Phase 1.3 and Phase 1.2 authorization/repository ports.

**Deliverables and acceptance evidence:**

- Reject malformed, expired, wrong-audience, wrong-issuer, unsupported
  algorithm, invalid-signature, and unavailable-key cases safely.
- New verified identities receive no tenant membership or permission
  implicitly; fixed role mappings deny unknown roles.
- Policy membership authorization binds identity, tenant, active membership,
  and role permission in the operation transaction; revocation races are
  tested against PostgreSQL.
- Protected `/v1/me` reports only the resolved identity and active
  memberships, and fails closed when authentication or persistence is
  unavailable.
- Evidence: `packages/identity/`, API tests, and PostgreSQL integration tests;
  see [identity-tenant-authorization-v1](../architecture/identity-tenant-authorization-v1.md)
  and [ADR-0004](../architecture/decisions/ADR-0004-identity-and-authorization.md).

**Known follow-ups:** No live provider is configured. This is stateless bearer
token verification, not a session service; MFA/step-up, provider lifecycle
operations, and complete resource/action authorization are absent.

## Phase 1.5 — Tenant onboarding and membership provisioning

**Objective and boundary:** Provide authenticated tenant creation with an
initial owner, and tenant-scoped management of memberships for existing
verified identities, using the existing database authorization and transaction
model.

**Dependencies:** Phase 1.4.

**Deliverables and acceptance evidence:**

- Tenant retrieval, membership roster, membership creation, and membership
  update routes are protected. The tenant-create repository transaction and
  initial-owner assignment remain implemented, but public `POST /v1/tenants`
  is hard-disabled pending an approved admission boundary.
- Tenant IDs are server-generated by the repository transaction.
- Fixed role rules, owner protection, no self-provisioning/self-role change,
  active/suspended/revoked transitions, expected revisions, cross-tenant
  denials, and mutation events are implemented.
- Evidence: `apps/api/src/app.ts`,
  `packages/policy-postgres/src/tenant-repository.ts`,
  tenant migrations, API tests, and PostgreSQL integration tests; see
  [tenant-onboarding-membership-v1](../architecture/tenant-onboarding-membership-v1.md).

**Known follow-ups:** Existing identities must have authenticated at least
once; invitations, membership UI, custom roles, owner transfer, and production
tenant administration are absent. The repository has an atomic tenant-create
transaction, but the public `POST /v1/tenants` route is hard-disabled with
`403 TENANT_CREATION_DISABLED` until approved, durable abuse controls are
implemented. No admission authorizer, limiter, or trusted-proxy policy is
implemented.

## Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails

**Status:** IN PROGRESS. Tasks 01–05 are accepted: tenant-scoped policy
summary queries and the protected collection, summary-detail, version-history,
single-version, and lifecycle-event read APIs are implemented and covered by
API, service, and restricted-role PostgreSQL integration tests. This does not
complete Phase 1.6.

| Task                                                                 | Status                                                          | Evidence / blocker                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------- | --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 01 Tenant-scoped policy summary query and pagination                 | ACCEPTED                                                        | Existing protected summary listing and restricted-role PostgreSQL coverage.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 02 Protected policy collection API                                   | ACCEPTED                                                        | Existing protected collection API and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 03 Protected policy detail API                                       | ACCEPTED                                                        | Existing tenant-scoped detail API and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 04 Version history and version detail APIs                           | ACCEPTED                                                        | Existing version-page and detail APIs and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 05 Lifecycle event history API                                       | ACCEPTED                                                        | Existing tenant-scoped event history API and tests.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 06.1 Idempotency architecture and security decision review           | ARCHITECTURE REVIEW COMPLETE; DETAILED SIGN-OFFS PENDING        | Policy-create-only architecture approved by product owner on 2026-12-05 and recorded in [ADR-0006](../architecture/decisions/ADR-0006-durable-api-idempotency.md). Exact DB role grants, secret custody/rotation/backup, capacity and measured timeout remain under specialist review.                                                                                                                                                                                                                                                                                   |
| 06.2 Secure keys, strict JSON, canonicalization, and HMAC foundation | ACCEPTED WITH FOLLOW-UP | Independent final audit disposition is ACCEPTED WITH FOLLOW-UP. The independent rerun passed 57 focused helper/API tests across four test files, and route-level integration findings were resolved. Earlier PostgreSQL 17.12 Task 06.5 evidence remains 37 integration tests and 165 full-suite tests passed; it was not rerun during this independent review because database credentials and variables were unavailable. HMAC custody/rotation/recovery/retention, production database/key configuration and operational sign-offs, backup/recovery, monitoring/capacity, load-tested wait approval, and PostgreSQL 17 `ProcessInterrupts` compatibility remain open. |
| 06.3 PostgreSQL idempotency persistence                              | IMPLEMENTATION REPORTED COMPLETE; AUDIT ACCEPTED WITH FOLLOW-UP | Independent audit disposition: Accept with Follow-up. Original persistence evidence: migration `0008`, repository transaction operations, forced RLS, constraints, and 27 PostgreSQL integration tests. Outstanding follow-ups: exact named-constraint assertions; statement-timeout regression; feasible engine-generated serialization/deadlock verification; production role/grant/inheritance review; HMAC custody/rotation and historical-key retention; backup/recovery; monitoring/capacity; load-tested reservation wait configuration.                          |
| 06.4 Transaction atomicity and concurrency                           | ACCEPTED WITH FOLLOW-UP                                         | Independent audit verdict formally recorded on 2026-12-11. Implementation-run validation: PostgreSQL 17.12; 4 diagnostic tests passed; 35 PostgreSQL integration tests passed with zero skipped; 161 full-suite tests passed with zero skipped across 16 files. Format, lint, typecheck, build, and diff checks passed. Reviewer-rerun evidence is separately 71 non-database tests passed across 5 files. LOW follow-up: revalidate internal `ProcessInterrupts` diagnostics across PostgreSQL 17 minor versions and future image upgrades; unknown values fail closed. |
| 06.5 Integration tests and final acceptance                          | EVIDENCE COMPLETE; RECOMMENDATION: ACCEPT WITH FOLLOW-UP        | Final-tree PostgreSQL 17.12 run: 37 integration tests and 165 full-suite tests passed with zero skips; 4 timeout diagnostics and 34 focused API/identity tests passed. The focused PostgreSQL role/semantic-validation selection passed 2 tests (35 deselected by filter). Format, lint, typecheck, build, and diff checks passed. Other mutation routes and external P0/operational gates remain open; Phase 1.6 stays IN PROGRESS.                                                                                                                                     |

**Design specifications and current implementation status:**
[Protected Policy API v1](../architecture/policy-api-v1.md) defines the API
contract; its protected read surface listed above and policy-create route with
durable idempotency are implemented, while other mutation routes remain
unimplemented.
[ADR-0005](../architecture/decisions/ADR-0005-tenant-creation-admission-guard.md)
records a proposed fail-closed tenant-creation admission architecture;
required product/security decisions remain open.
[Durable API idempotency v1](../architecture/idempotency-v1.md) and
[ADR-0006](../architecture/decisions/ADR-0006-durable-api-idempotency.md)
record the approved policy-create-only architecture; tenant-create idempotency
is deferred. Task 06.4 implements the create route and atomic replay flow; its
independent audit returned Accept with Follow-up on 2026-12-11. The
implementation-run PostgreSQL validation passed against PostgreSQL 17.12
(4 diagnostic, 35 integration, and 161 full-suite tests; zero skipped in both
database-backed suites); the reviewer separately reran 71 non-database tests.
The LOW internal `ProcessInterrupts` compatibility follow-up remains for
PostgreSQL 17 minor versions and future image upgrades.
Task 06.3's independent audit is Accept with Follow-up; retain its exact
constraint-mapping, statement-timeout, engine-generated contention, production
role/grant, secret custody/rotation/retention, backup/recovery,
monitoring/capacity, and load-testing follow-ups. Task 06.5 final integration
evidence is complete with a recommendation of ACCEPT WITH FOLLOW-UP. Phase 1
remains IN PROGRESS; Phase 1.7 remains IN PROGRESS and ACCEPTANCE BLOCKED.

**Objective:** Connect existing deterministic policy and lifecycle capabilities
to the authenticated Fastify API, reusing verified identity, database-backed
tenant authorization, existing policy lifecycle logic, and PostgreSQL
persistence. Verify the existing tenant and membership API flows and prevent
public tenant creation from being exposed without an explicit safe
abuse-control boundary.

**Dependencies:** Phases 1.1–1.5, in the stated order. Reuse accepted services,
contracts, role permissions, repositories, migrations, and transaction
boundaries; do not rebuild them.

### Deliverables

1. **Protected policy API**
   - Compose the existing `PolicyManagementService`,
     `createPolicyPostgresRepository`, `MembershipPolicyAuthorization`, and
     `createPolicyActorContext`.
   - Derive actor identity only from the verified server-side principal.
     Treat a requested tenant as untrusted until current database membership
     authorization succeeds. Ignore/reject client-supplied actor, role, or
     permission claims.
   - Provide tenant-scoped policy creation, retrieval, and listing; add
     repository/service listing support only where the existing contracts do
     not provide it.
   - Expose draft update and version operations, publication validation and
     publication, disable, rollback, and authorized version/event reads
     consistent with existing service methods.
   - Preserve optimistic concurrency, revision conflicts, atomic lifecycle
     transitions/events, generic cross-tenant behavior, and safe API errors.
   - Never present a policy evaluation result as authority to execute an
     action.
   - Preserve the existing policy permission mapping:

     | Tenant role    | `policy:create` | `policy:read` | `policy:edit` | `policy:publish` | `policy:disable` | `policy:rollback` |
     | -------------- | --------------: | ------------: | ------------: | ---------------: | ---------------: | ----------------: |
     | owner          |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
     | admin          |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
     | policy_manager |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
     | developer      |             Yes |           Yes |           Yes |               No |               No |                No |
     | auditor        |              No |           Yes |            No |               No |               No |                No |
     | viewer         |              No |           Yes |            No |               No |               No |                No |

2. **Tenant and membership API verification**
   - Add successful and denied API tests for tenant creation/retrieval,
     initial owner membership, roster reads, existing-identity provisioning,
     role changes, suspension, reactivation, revocation, unauthorized role
     assignments, cross-tenant access, owner protections, stale revisions,
     and concurrent modifications.
   - Exercise HTTP routes and real PostgreSQL behavior where the acceptance
     claim depends on persistence, locking, or transaction semantics; unit
     mocks alone are insufficient evidence for those claims.
   - Preserve and verify the current tenant/membership permission mapping:

     | Tenant role    | `tenant:read` | `membership:read` | `membership:create` | `membership:update` | `membership:suspend` | `membership:revoke` |
     | -------------- | ------------: | ----------------: | ------------------: | ------------------: | -------------------: | ------------------: |
     | owner          |           Yes |               Yes |                 Yes |                 Yes |                  Yes |                 Yes |
     | admin          |           Yes |               Yes |                 Yes |                 Yes |                  Yes |                 Yes |
     | policy_manager |           Yes |                No |                  No |                  No |                   No |                  No |
     | developer      |           Yes |                No |                  No |                  No |                   No |                  No |
     | auditor        |           Yes |               Yes |                  No |                  No |                   No |                  No |
     | viewer         |           Yes |                No |                  No |                  No |                   No |                  No |

     The repository additionally restricts admin-role assignment to owners,
     prevents administrators from modifying owner/admin memberships, and
     denies self-provisioning and self-role changes.

3. **Tenant-creation abuse boundary**
   - Tenant creation must remain disabled/fail closed unless an explicit,
     safe abuse-control configuration is present and validated.
   - Authentication by itself must not enable self-service creation.
   - A missing, malformed, or unsafe control configuration must not leave
     public tenant creation unbounded.
   - If client IP is used, only an explicitly configured trusted-proxy
     boundary may supply forwarded client addresses; spoofable forwarded
     headers must not be trusted by default.
   - Keep tenant-creation authorization distinct from tenant membership and
     role authorization.
   - Do not introduce a generic platform-wide rate-limiting system or an
     undocumented quota.

4. **API and policy architecture documentation**
   - Record the implemented route contract, permissions, trusted tenant
     context, isolation/error behavior, concurrency semantics, test evidence,
     and limitations. State explicitly that API policy management is not
     runtime agent enforcement.

### Approved tenant-creation boundary and unresolved implementation decisions

Product-owner decision dated 2026-12-05 accepts only the ADR-0005
disabled-by-default architecture boundaries. No quota value or limiter
mechanism is approved. Before implementing self-service admission or
enablement, document and decide:

**Current-state warning:** `POST /v1/tenants` now authenticates and returns
`403 TENANT_CREATION_DISABLED` for authenticated callers regardless of
repository configuration. This hard-disabled route is not an admission guard;
no authorizer or durable quota exists. The accepted ADR-0005 boundary does not
approve enabling the endpoint. Do not expose or re-enable self-service until
the admission policy and operational decisions are complete, implemented, and
independently verified.

- Whether the boundary is enforced at the application, trusted edge, or both,
  and how API configuration fails closed when the control is absent.
- Whether a durable per-identity, per-tenant, per-network, or combined budget
  is appropriate; specify storage, atomicity across API replicas, expiry, and
  outage behavior.
- The quota/budget value and rationale, who owns and may change it, and how
  legitimate onboarding and abuse recovery are handled.
- The deployment-specific trusted-proxy configuration and how untrusted
  forwarded headers are rejected/ignored.
- Whether tenant creation remains opt-in per deployment and who is authorized
  to enable it.

Alternatives to evaluate include an application-level durable budget, an
explicitly configured trusted-edge limit, or a layered combination. They
have different consistency, deployment-coupling, spoofing, and failure-mode
tradeoffs. Select no alternative by assumption. If the choice changes
architecture or trust boundaries, record an ADR before implementation.
ADR-0005 records the approved disabled-by-default boundary, not a quota value,
eligibility policy, or enablement configuration. Numeric quotas, historical
usage reconciliation, administrator workflow, rollout cohort, operational
ownership, and trusted proxy topology remain unresolved. Until their decisions
and fail-closed tests exist, public self-service tenant creation is not
eligible for release.

### Measurable acceptance criteria

- Every policy API operation has a route-level positive and negative test for
  its permission; all six policy permissions are exercised against the
  existing role mapping.
- Permission tests prove owner/admin/policy_manager have all six policy
  permissions, developer lacks publish/disable/rollback, and auditor/viewer
  have read-only policy access.
- Every operation uses a verified principal and current database membership;
  requests with forged actor/role/permission or nonmember/cross-tenant context
  cannot read or mutate policy state.
- Tenant-scoped listing cannot disclose another tenant’s policies; test using
  at least two tenants and the restricted PostgreSQL application role.
- Invalid schemas, unknown fields, oversized requests, missing/invalid
  credentials, stale revisions, duplicate/concurrent updates, missing active
  policy, and unavailable persistence have documented stable safe outcomes.
- API mutation success and its lifecycle events commit together; injected
  event-write/database failures leave no partial policy mutation.
- Tenant/membership HTTP tests cover every flow and denial enumerated above;
  PostgreSQL tests verify durable revision, lock, role, event, and isolation
  behavior where applicable.
- Tenant permission tests cover all six roles against tenant read and each
  membership action, including owner/admin target restrictions and
  self-provisioning denial.
- Tenant creation is unavailable by default and remains unavailable for absent,
  malformed, untrusted-proxy, or failed abuse-control configuration. Tests
  demonstrate that spoofed forwarding headers cannot grant a trusted client
  identity. Any configured limit is tested at its documented boundary and
  across the documented failure mode.
- Captured errors and logs contain no token, submitted secret, full policy
  payload, or internal SQL/stack details; tests use canary values.
- Documentation describes only implemented and tested behavior; outstanding
  abuse-control decisions are visible and do not receive mitigation credit.

**Security trace:** SEC-PLAT-001/002/003/004/007; SEC-DATA-003;
SEC-TEST-001/002/004; TM-PLAT-001/002/003/004/011; R-001/R-002/R-003/R-004/
R-011. These references identify applicable controls; they do not imply that
the complete requirements are satisfied by this subphase.

**Known follow-ups:** No live identity provider, MFA/session service,
independent approval, comprehensive audit, runtime policy enforcement,
production deployment, or general rate-limiting product is implemented here.
SEC-PLAT-010 remains assigned to Phase 10. Its approved minimum
resource-consumption controls are a prerequisite to Phase 7 commercial
release; wider resource governance and scale hardening remain Phase 10 work.
Separately, tenant self-service remains hard-disabled until ADR-0005 admission
controls are resolved, implemented, and independently verified.

## Phase 1.7 — Security Core Integration Verification & Release Readiness

**Status:** IN PROGRESS; ACCEPTANCE BLOCKED.

**Objective:** Verify Phase 1 as one PostgreSQL-backed security-management
flow, establish requirements-to-test traceability, reconcile current
documentation/status, and perform a documented Phase 1 exit assessment.
This is not runtime-enforcement certification or production-readiness
approval.

**Dependencies:** Phases 1.1–1.6. Phase 1.6’s API and approved fail-closed
boundary must be implemented and independently audited before corresponding
claims can pass. Product-owner-approved architecture decisions do not count
as implementation evidence.

### Deliverables

- An end-to-end integration flow:
  **verified identity → active tenant membership → authorization → protected
  policy API → lifecycle service → PostgreSQL repository → transactional
  lifecycle event**.
- Positive and denied-path evidence for the end-to-end flow, using real
  PostgreSQL and the restricted application role.
- Security test evidence for the role/permission matrix; cross-tenant,
  unauthorized and revoked-member denial; owner protection; revisions and
  concurrency; input validation and size bounds; generic errors and log
  redaction; database outage/failure behavior; no client-controlled actor or
  privilege escalation; tenant creation abuse controls; and fail-closed
  security configuration.
- The SEC-AGENT-003 Phase 1 grant foundation: authenticated workload identity;
  issuer and tenant binding; audience restriction; explicit actions/resources;
  not-before/expiry; stable grant ID; server-controlled issuance/revocation;
  policy-version binding and revocation freshness; unknown actions denied.
  This does not include execution-boundary enforcement.
- Explicit confirmation that SEC-PLAT-001 remains a P0 production-exposure
  gate until live IdP integration, session lifecycle/expiry/revocation,
  designated-action MFA/step-up, and their tests are accepted.
- Preserve SEC-TEST-001's approved dual mapping: Phase 1.4 for identity,
  membership, authorization and current protected APIs; Phase 6 for future
  console/SaaS surfaces and their authorization/isolation tests. The full
  requirement remains incomplete.
- A requirements-to-test evidence matrix using unchanged security requirement
  IDs, original priorities, phase assignments, and risk/threat references.
  Distinguish **implemented and tested**, **partial**, **not implemented**,
  and **unverified**. Link each positive claim to code and an executed test
  artifact; document uncovered acceptance criteria and owner decisions.
- Reconciled roadmap, architecture, baseline, threat, risk, and product
  documentation. Preserve ADR decisions and migration history. No future
  capability may be described as implemented.
- A Phase 1 exit review recording passed/failed criteria, evidence, open risks,
  exceptions/owners, and explicitly deferred work. Do not mark the phase
  complete merely because the document exists.

### Measurable acceptance criteria

- The full integrated success path persists policy state and matching
  attributable lifecycle events in one transaction; the corresponding denied
  path persists no successful mutation/event.
- Automated tests cover every policy role/permission pair and every tenant
  membership role/action pair in the documented API surface. Denials include
  cross-tenant, inactive/revoked membership, unknown role, owner protection,
  stale revision, and concurrent conflicting update/publication.
- Validation tests cover malformed bodies, unknown properties, invalid query
  and path parameters, and configured body-size limits; error and log canaries
  confirm no sensitive values are disclosed.
- Failure injection verifies missing identity/security configuration and
  database unavailability fail closed; event persistence failure cannot leave
  partial policy state. Abuse-control tests meet Phase 1.6’s documented
  deployment/configuration boundary.
- SEC-AGENT-003 Phase 1 grant-foundation acceptance tests prove every binding,
  time/revocation condition, version/freshness rule, and default-deny rule.
  Phase 2 owns genuine SDK/adapter/gateway integration and exact
  action/resource authorization at the actual execution boundary, including
  direct-bypass, replay, TOCTOU, revocation and dependency-failure tests. No
  Phase 1 evidence is runtime enforcement, and no agent execution capability
  may be advertised or enabled before Phase 2 acceptance.
- The traceability matrix includes all requirements listed in the existing
  Phase 1 mapping and all Phase 1.4/1.5 identity, authorization, and tenant
  isolation requirements; each row records current status and exact evidence
  or a specific gap. Existing later-phase assignments remain unchanged.
- The exit checklist below is reviewed and every criterion is either evidenced
  or explicitly recorded as unmet with owner and disposition. No criterion is
  deemed satisfied by design text or an unexecuted test.

**Security trace:** SEC-PLAT-001/002/003/004/007; SEC-AGENT-003;
SEC-DATA-003; SEC-TEST-001/002/004; TM-PLAT-001/002/003/004/008/011;
R-001/R-002/R-003/R-004/R-008/R-011. For applicable later-phase requirements,
the matrix records their assigned phase and deferral rather than claiming
Phase 1 completion.

**Known follow-ups:** An integrated management API is not runtime agent
interception. A passing Phase 1 review cannot claim tool execution protection,
production deployment, live provider activation, MFA, independent approvals,
comprehensive/tamper-proof audit, or enterprise readiness.

## Requirements and threat traceability

The existing baseline remains authoritative for requirement IDs, priorities,
and assigned phases. The following table maps Phase 1 planning to that baseline
without changing it. The “evidence status” column describes the checkpoint,
not the future acceptance criteria.

| Requirement   | Existing assignment / checkpoint                                            | Phase 1 relationship and required evidence                                                                                                                                                                                                                       | Threats / risks                                        |
| ------------- | --------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| SEC-PLAT-001  | Phase 1.4; partial                                                          | 1.4 verifies configured bearer access tokens and `/v1/me`; 1.6/1.7 must prove protected routes fail closed. Session lifecycle, MFA, and live provider remain gaps; do not claim full satisfaction.                                                               | TM-PLAT-001/002/010; R-002                             |
| SEC-PLAT-002  | Phase 1.4; partial                                                          | 1.5 adds tenant/membership routes; 1.6/1.7 require a complete matrix for the protected policy and tenant APIs and all cross-resource/tenant denials.                                                                                                             | TM-PLAT-002/003/010; R-002/R-003                       |
| SEC-PLAT-003  | Phase 1.4; partial                                                          | Verify scoped policy and membership persistence across tenants. Derived stores and production tenant isolation remain absent.                                                                                                                                    | TM-PLAT-003/007/008; R-003                             |
| SEC-PLAT-004  | Phase 1; partial                                                            | 1.1–1.3 provide deterministic evaluation/lifecycle/persistence. 1.6 verifies API lifecycle authorization and immutable version semantics. Independent approval, cryptographic integrity, runtime cache invalidation remain unmet.                                | TM-PLAT-004, TM-AGENT-001/009/012; R-004               |
| SEC-PLAT-007  | Phase 1; partial                                                            | 1.6/1.7 verify request schema, unknown-field, size-bound, semantic validation, and safe-error behavior on product routes.                                                                                                                                        | TM-PLAT-001/006/012; R-001                             |
| SEC-AGENT-003 | P0; Phase 1 grant foundation / Phase 2 runtime enforcement (approved split) | Phase 1.7 must implement and test the authenticated grant foundation. Phase 2 must integrate actual execution-boundary enforcement and its bypass/replay/TOCTOU/revocation/dependency tests. The split was approved 2026-12-05; neither deliverable is complete. | TM-AGENT-001/002/004/007; R-013/R-016/R-019            |
| SEC-DATA-003  | Phase 1; partial                                                            | 1.6/1.7 test token/payload/error canaries on new routes and logs. Existing limited header redaction does not satisfy complete coverage.                                                                                                                          | TM-PLAT-006/007/008; R-006/R-007/R-008                 |
| SEC-TEST-002  | Phase 1; partial                                                            | Existing engine/lifecycle evidence plus 1.7 integrated authorization, lifecycle and denial tests. AI-score independence and runtime bypass tests remain out of scope.                                                                                            | TM-PLAT-004, TM-AGENT-001/012; R-004/R-013/R-024       |
| SEC-TEST-004  | Phase 1; not implemented for product inputs                                 | 1.6/1.7 add malformed, unknown-field, boundary/oversize and relevant route-input tests. Fuzzing/SSRF for absent integrations remains deferred.                                                                                                                   | TM-PLAT-001/007/012, TM-AGENT-002/003/010; R-001/R-012 |
| SEC-TEST-001  | Phase 1.4 and Phase 6 (both retained; approved)                             | Phase 1.4 covers authentication, identity, membership, authorization and current protected APIs; Phase 6 covers future console/SaaS surfaces and their authorization/isolation tests. Neither assignment claims full requirement satisfaction.                   | TM-PLAT-002/003/010; R-002/R-003                       |
| SEC-OPS-001   | Phase 4; partial for lifecycle events                                       | Phase 1 verifies lifecycle-event atomicity/attribution only. Comprehensive audit, integrity against privileged operators, and broad event coverage stay in Phase 4.                                                                                              | TM-PLAT-004/008/010, TM-AGENT-001/005; R-008/R-010     |
| SEC-PLAT-010  | Phase 10 owner; Phase 7 minimum-control release dependency                  | Tenant hard-disable does not satisfy the requirement. Minimum resource-consumption controls must be implemented and accepted before Phase 7 commercial release; broader resource governance and scale hardening remain in Phase 10.                              | TM-PLAT-001/011, TM-AGENT-011; R-001/R-011/R-023       |

### Approved dispositions and remaining requirements

Product-owner decisions dated 2026-12-05 are recorded here and in the security
requirements:

- **SEC-AGENT-003:** P0 remains. Phase 1.7 owns the authenticated grant
  foundation and its acceptance tests; Phase 2 owns actual runtime execution
  enforcement and bypass/replay/TOCTOU/revocation/dependency tests. The Phase 1
  foundation is not yet implemented. No agent execution capability may be
  advertised or enabled before Phase 2 acceptance.
- **SEC-PLAT-001:** All P0 controls remain required. Account-scoped production
  API exposure stays blocked until live IdP integration, session
  lifecycle/expiry/revocation, designated-action MFA/step-up, and tests are
  accepted. Existing JWT verification is partial evidence only.
- **SEC-PLAT-010:** Ownership remains Phase 10. Minimum resource-consumption
  controls are a prerequisite to Phase 7 commercial release; broader
  resource-governance and scale-hardening work remains in Phase 10. Tenant
  hard-disable is not satisfaction.
- **SEC-TEST-001:** The approved dual mapping is Phase 1.4 for identity,
  membership, authorization and current protected APIs, and Phase 6 for future
  console/SaaS surfaces and their authorization/isolation tests. Full
  requirement acceptance remains outstanding.
- **ADR-0005:** Only the disabled-by-default architecture is accepted.
  Numeric quota values, historical usage reconciliation, administrator
  workflow, operational ownership, rollout cohort, and trusted proxy topology
  remain unresolved; tenant self-service remains hard-disabled.
- **ADR-0006:** Policy-create-only idempotency architecture is accepted.
  Task 06.3 is Accept with Follow-up. Task 06.4 was formally recorded as
  Accept with Follow-up on 2026-12-11; the `ProcessInterrupts` minor-version
  compatibility follow-up remains. Task 06.5 evidence is complete with a
  recommendation of ACCEPT WITH FOLLOW-UP.
  Detailed database/security/operations sign-offs remain outstanding;
  tenant-create idempotency is excluded from the initial scope.

Risk references use the current [risk register](../security/security-risk-register.md);
threat references use the current [threat model](../security/threat-model.md).
The Phase 1.7 evidence matrix must expand this planning map into individual
acceptance claims with direct source and executed-test references.

### P0 evidence checkpoint (not a Phase 1 acceptance)

This checkpoint records current implementation and tests actually executed.
Partial or unmet status is not acceptance; Phase 1 release gates remain open.

| Requirement   | Control / implementation                                                                                                                                                                         | Executed tests and evidence                                                                                                                                                                                                                        | Disposition / remaining gap                                                                                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SEC-PLAT-001  | Configured JWT verification and verified-principal API boundary: `packages/identity/src/jwt.ts`, `packages/identity/src/service.ts`, `apps/api/src/app.ts`.                                      | Identity JWT tests for signature/claim rejection and JWKS failures; service tests for invalid headers and unavailable persistence; API test “uses generic errors for invalid tokens and unavailable identity services”; full suite passed.         | PARTIAL. No live identity provider configuration, session lifecycle/revocation service, or MFA/step-up evidence; external provider/product approval remains needed.             |
| SEC-PLAT-002  | Fixed role permissions and current database membership checks: `packages/identity/src/permissions.ts`, policy authorization and tenant repositories.                                             | Permission vocabulary test; protected API denials; PostgreSQL “enforces database-backed roles and rejects a caller-selected foreign tenant”; Task 06.4 policy-create tests cover current `policy:create` authorization and replay reauthorization. | PARTIAL. Full role/action coverage for every mutation is unavailable because other policy mutation routes are not integrated.                                                   |
| SEC-PLAT-003  | Tenant-scoped queries, forced RLS and restricted app role: migrations `packages/policy-postgres/migrations/0001_policy_store.sql`–`0008_policy_create_idempotency.sql`; PostgreSQL repositories. | PostgreSQL tests cover existing RLS surfaces, policy-idempotency RLS isolation, restricted-role grants, and transaction-context reset; 27 integration tests passed.                                                                                | PARTIAL. Production role grants and inheritance still require database/platform review; test-role coverage is not production-grant approval.                                    |
| SEC-PLAT-004  | Deterministic evaluator and lifecycle invariants: `packages/policy-engine/src/evaluate.ts`, `packages/policy-management/src/service.ts`.                                                         | Policy evaluator suite; lifecycle tests for competing publication and event-failure rollback; PostgreSQL history/atomicity tests; full and integration suites passed.                                                                              | PARTIAL. No runtime enforcement, independent approval, cryptographic content integrity, or runtime cache invalidation.                                                          |
| SEC-PLAT-007  | Strict schemas, duplicate-aware parser, validated-command canonicalizer, bounded body: `apps/api/src/request-json.ts`, `apps/api/src/request-canonicalization.ts`, `apps/api/src/app.ts`.        | Request JSON duplicate/syntax/unknown-field/runtime-value tests; API 1 MiB boundary test; Task 06.4 policy-create route tests exercise the pipeline against raw JSON.                                                                              | PARTIAL. Other product input surfaces remain unimplemented; no fuzzing campaign is claimed.                                                                                     |
| SEC-AGENT-003 | No authenticated agent grant model or tool-execution enforcement exists. Policy selectors are not grants.                                                                                        | No grant/enforcement acceptance test exists; evaluator tests only exercise deterministic policy matching.                                                                                                                                          | P0 scope split approved 2026-12-05. Phase 1 grant foundation and Phase 2 execution enforcement are both unimplemented; no agent execution capability before Phase 2 acceptance. |
| SEC-DATA-003  | Generic API errors and limited sensitive-header redaction: `apps/api/src/app.ts`, server logging configuration.                                                                                  | API tests cover generic failures and selected response canaries; full suite passed.                                                                                                                                                                | PARTIAL / UNVERIFIED. No complete log-canary audit across all routes, services and database failures was run.                                                                   |
| SEC-TEST-001  | Identity, role, tenant and current protected API tests across `packages/identity`, `packages/policy-postgres/integration`, and `apps/api`.                                                       | JWT, role-permission, restricted-role RLS, real `/v1/me`, cross-tenant policy/API tests; historical full suite: 143 passed/no skips and PostgreSQL suite: 27 passed; Task 06.4 adds current policy-create/replay authorization coverage.           | PARTIAL. Approved Phase 1.4/Phase 6 dual mapping is retained; provider/session lifecycle and future-surface matrix remain absent.                                               |
| SEC-TEST-002  | Policy semantics and lifecycle tests: `packages/policy-engine/src/evaluate.test.ts`, `packages/policy-management/src/service.test.ts`.                                                           | Determinism/order, deny-overrides, approval, role-denial, lifecycle atomicity and concurrent-publication tests; full and PostgreSQL suites passed.                                                                                                 | PARTIAL. No runtime execution-bypass test is possible before Phase 2 enforcement exists.                                                                                        |
| SEC-TEST-004  | Strict parser and request/schema boundary tests: `apps/api/src/request-json.test.ts`, `apps/api/src/validation.test.ts`.                                                                         | Duplicate keys, malformed/trailing JSON, unsafe numbers, unknown fields, unsupported runtime values, size boundaries, and Task 06.4 escaped/nested duplicate-name raw-body cases.                                                                  | PARTIAL. No fuzzing campaign or absent-integration SSRF testing is claimed.                                                                                                     |
| SEC-PLAT-010  | Public tenant self-service route is hard-disabled in `apps/api/src/app.ts`; no general rate/work budget is implemented.                                                                          | API tests “keeps tenant creation disabled…” and “does not let authenticated requests bypass…”; full suite passed.                                                                                                                                  | Route disable is not satisfaction. SEC-PLAT-010 remains owned by Phase 10, with minimum resource controls required before Phase 7 commercial release.                           |

## Phase 1 non-goals and deferred work

The following are not Phase 1 deliverables unless a narrow dependency is
already required by an approved requirement:

- Agent SDK, tool execution, runtime interception/enforcement, decision-token
  protocol, replay protection, and action-bound approvals (Phase 2).
- Agent discovery/registration, identity/provenance, risk scoring, and
  assessment (Phase 3).
- Independent human approval service and full audit analytics/monitoring
  product (Phase 4).
- Attack lab and security benchmark (Phase 5).
- Web console, SaaS control plane, billing, subscriptions, and privacy
  lifecycle product (Phase 6).
- Commercial release and production deployment, supply-chain, and operational
  controls assigned to Phase 7.
- Advanced governance (Phase 8), enterprise SSO/advanced governance (Phase 9),
  general platform-wide rate limiting and production hardening (Phase 10), and
  ecosystem expansion (Phase 11).
- Live provider activation, MFA/session lifecycle, email invitations, custom
  roles, membership UI, backup/recovery operations, and independent security
  assessment remain limitations unless separately approved and assigned.

Phase 1 completion does **not** mean runtime agent enforcement, production
readiness, comprehensive audit, or enterprise assurance.

## Phase 1 exit checklist

The exit reviewer records evidence links and pass/fail for each item:

1. Deterministic policy evaluation and explanations meet Phase 1.1 acceptance.
2. Validated lifecycle operations, immutable published versions, and durable
   persistence meet Phases 1.2–1.3 acceptance.
3. Verified identity and current tenant membership authorization are tested;
   configuration gaps are explicit.
4. The protected policy API meets Phase 1.6 contract and authorization
   acceptance.
5. Tenant and membership success/denial flows, including concurrency and
   owner protections, have API and applicable PostgreSQL evidence.
6. Tenant isolation and authorization evidence covers the scoped Phase 1 data
   paths and restricted database role.
7. Tenant creation remains hard-disabled and tested. The approved ADR-0005
   boundary is recorded; do not treat it as an implemented admission system.
   Any future enablement requires resolved eligibility, quotas, recovery,
   operations, rollout, and proxy-trust decisions, implementation, and
   independent verification.
8. The integrated PostgreSQL-backed success and denied flows verify state,
   authorization, and transactional events.
9. Documentation and requirements-to-test evidence reflect actual
   implementation; open risks and requirement gaps have owners/dispositions.
10. Limitations and later-phase work are explicit; no runtime enforcement,
    provider activation, MFA, comprehensive audit, or production-readiness
    claim is made without evidence.
11. Implement and test the SEC-AGENT-003 Phase 1 grant foundation: authenticated
    workload identity; issuer/tenant/audience binding; explicit actions and
    resources; not-before/expiry; stable grant identifier; server-controlled
    issuance and revocation; policy-version binding and revocation freshness;
    unknown/unspecified actions denied. A grant schema alone is insufficient.
12. Record the approved SEC-AGENT-003 Phase 2 dependency: actual SDK/adapter/
    gateway integration and exact authorization at the execution boundary,
    fail-closed invalid/stale/expired/unavailable handling, and direct-bypass,
    replay, TOCTOU, revocation, and dependency-failure tests. Preserve P0
    priority; no agent execution capability is advertised or enabled before
    Phase 2 acceptance.
13. Preserve SEC-PLAT-001 as a P0 production-exposure gate. Do not expose
    account-scoped production APIs until live identity-provider integration,
    session lifecycle/expiry/revocation, designated-action MFA/step-up, and
    their tests are accepted. Existing JWT verification is partial evidence.
14. Preserve the approved SEC-TEST-001 dual mapping: Phase 1.4 for
    authentication, identity, membership, authorization and current protected
    APIs; Phase 6 for future console/SaaS surfaces and their
    authorization/isolation tests. Do not mark the full requirement satisfied.
15. Keep SEC-PLAT-010 assigned to Phase 10 and record that minimum
    resource-consumption controls are required before Phase 7 commercial
    release. Tenant-creation hard-disable satisfies neither this requirement
    nor its Phase 7 dependency.
16. Keep ADR-0006 implementation status distinct from its approved
    policy-create-only architecture. Task 06.3 is Accept with Follow-up.
    Task 06.4 was formally recorded as Accept with Follow-up on 2026-12-11;
    preserve the LOW `ProcessInterrupts` minor-version/image compatibility
    follow-up. Task 06.5 evidence is complete with a recommendation of ACCEPT
    WITH FOLLOW-UP. Complete
    database/platform review of exact grants and security/operations review of
    custody, rotation, backup and capacity. Tenant-create idempotency remains
    excluded from the initial scope.

An unmet release/security gate must remain visible and be dispositioned by an
authorized owner; this checklist is not permission to waive it.
