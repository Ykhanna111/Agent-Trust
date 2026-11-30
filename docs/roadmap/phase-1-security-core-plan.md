# Phase 1 — Security Core & Policy Engine

This document is the detailed execution and acceptance plan for Phase 1 of the
approved 12-phase roadmap. It does not change the master roadmap or claim that
planned work is complete. Subphase status reflects the repository at the
current consolidation checkpoint; acceptance criteria for unfinished work
require implementation and recorded test evidence.

## Phase 1 status

**IN PROGRESS.** Phases 1.1–1.5 have accepted implementation foundations with
the follow-ups and boundaries recorded below. Phase 1.6 is **IN PROGRESS**:
Tasks 01–05 (the protected, tenant-scoped policy read surface) are accepted,
while policy mutation APIs, durable API idempotency, complete tenant/membership
verification, and tenant-creation abuse controls remain outstanding. Phase 1.7
is **NOT STARTED**. Phase 1 completion requires the exit review and evidence in
this plan; no subphase is production-ready merely because a later subphase
depends on it.

## Subphase inventory and dependency order

The required dependency chain is:

**1.1 → 1.2 → 1.3 → 1.4 → 1.5 → 1.6 → 1.7 → Phase 1 exit review**

Reuse accepted foundations at each step. This order does not waive known
follow-ups or release gates in an earlier subphase.

| Subphase | Official title                                             | Status                                                              |
| -------- | ---------------------------------------------------------- | ------------------------------------------------------------------- |
| 1.1      | Policy domain model and deterministic evaluation engine    | COMPLETE                                                            |
| 1.2      | Policy lifecycle and trusted policy management             | DOMAIN FOUNDATION COMPLETE; production controls pending             |
| 1.3      | PostgreSQL persistence adapter and transactional integrity | PERSISTENCE FOUNDATION COMPLETE; identity foundation added in 1.4   |
| 1.4      | Trusted identity, tenant membership, and authorization     | IDENTITY FOUNDATION COMPLETE; provider and product controls pending |
| 1.5      | Tenant onboarding and membership provisioning              | ONBOARDING FOUNDATION IMPLEMENTED; invitations and UI pending       |
| 1.6      | Protected Policy API & Tenant Provisioning Guardrails      | IN PROGRESS; Tasks 01–05 accepted; remaining work pending           |
| 1.7      | Security Core Integration Verification & Release Readiness | NOT STARTED                                                         |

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

- Protected tenant creation, retrieval, membership roster, membership
  creation, and membership update routes.
- Initial owner and tenant are created atomically; tenant IDs are
  server-generated.
- Fixed role rules, owner protection, no self-provisioning/self-role change,
  active/suspended/revoked transitions, expected revisions, cross-tenant
  denials, and mutation events are implemented.
- Evidence: `apps/api/src/app.ts`,
  `packages/policy-postgres/src/tenant-repository.ts`,
  tenant migrations, API tests, and PostgreSQL integration tests; see
  [tenant-onboarding-membership-v1](../architecture/tenant-onboarding-membership-v1.md).

**Known follow-ups:** Existing identities must have authenticated at least
once; invitations, membership UI, custom roles, owner transfer, and production
tenant administration are absent. Tenant creation currently permits any
verified active identity and has no durable abuse limit. The onboarding
architecture makes an abuse-control gate release-blocking before public
self-service; an operational limiter and explicit trusted-proxy policy are
not yet implemented.

## Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails

**Status:** IN PROGRESS. Tasks 01–05 are accepted: tenant-scoped policy
summary queries and the protected collection, summary-detail, version-history,
single-version, and lifecycle-event read APIs are implemented and covered by
API, service, and restricted-role PostgreSQL integration tests. This does not
complete Phase 1.6.

**Design specifications and current implementation status:**
[Protected Policy API v1](../architecture/policy-api-v1.md) defines the API
contract; its protected read surface listed above is implemented, while
mutation routes remain unimplemented.
[ADR-0005](../architecture/decisions/ADR-0005-tenant-creation-admission-guard.md)
records a proposed fail-closed tenant-creation admission architecture;
required product/security decisions remain open.
[Durable API idempotency v1](../architecture/idempotency-v1.md) and
[ADR-0006](../architecture/decisions/ADR-0006-durable-api-idempotency.md)
propose operation-specific durable key records for policy and tenant
creation; their approval, migration, implementation, and tests are outstanding.
Task 06, durable policy API idempotency, remains unimplemented.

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

### Abuse-control decision required before implementation

No quota value or limiter mechanism is approved by this plan. Before
implementing self-service enablement, document and decide:

**Current-state warning:** This is a future acceptance requirement, not an
existing control. With authentication and persistence configured, current
`POST /v1/tenants` permits an authenticated active internal identity to create
a tenant and become its initial owner. No code-level self-service disable
switch, admission guard, or durable quota exists. ADR-0005 is Proposed and
does not disable or protect the endpoint. Public exposure remains blocked
until an approved guard is implemented and verified.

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
ADR-0005 records a recommendation only; it does not approve a quota value,
eligibility policy, or enablement configuration.
Until the decision and fail-closed tests exist, public self-service tenant
creation is not eligible for release.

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
production deployment, or general rate-limiting product is in scope. SEC-PLAT-010
remains assigned to Phase 10 in the existing requirements baseline; the
Phase 1.5 tenant-onboarding document separately makes an abuse-control gate a
prerequisite to public self-service. This plan preserves both statements and
requires the release boundary to be explicitly reconciled, not silently
reassigned.

## Phase 1.7 — Security Core Integration Verification & Release Readiness

**Status:** NOT STARTED.

**Objective:** Verify Phase 1 as one PostgreSQL-backed security-management
flow, establish requirements-to-test traceability, reconcile current
documentation/status, and perform a documented Phase 1 exit assessment.
This is not runtime-enforcement certification or production-readiness
approval.

**Dependencies:** Phases 1.1–1.6. Phase 1.6’s API and abuse-boundary decisions
must be implemented before their corresponding claims can pass.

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

| Requirement   | Existing assignment / checkpoint                                   | Phase 1 relationship and required evidence                                                                                                                                                                                        | Threats / risks                                        |
| ------------- | ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| SEC-PLAT-001  | Phase 1.4; partial                                                 | 1.4 verifies configured bearer access tokens and `/v1/me`; 1.6/1.7 must prove protected routes fail closed. Session lifecycle, MFA, and live provider remain gaps; do not claim full satisfaction.                                | TM-PLAT-001/002/010; R-002                             |
| SEC-PLAT-002  | Phase 1.4; partial                                                 | 1.5 adds tenant/membership routes; 1.6/1.7 require a complete matrix for the protected policy and tenant APIs and all cross-resource/tenant denials.                                                                              | TM-PLAT-002/003/010; R-002/R-003                       |
| SEC-PLAT-003  | Phase 1.4; partial                                                 | Verify scoped policy and membership persistence across tenants. Derived stores and production tenant isolation remain absent.                                                                                                     | TM-PLAT-003/007/008; R-003                             |
| SEC-PLAT-004  | Phase 1; partial                                                   | 1.1–1.3 provide deterministic evaluation/lifecycle/persistence. 1.6 verifies API lifecycle authorization and immutable version semantics. Independent approval, cryptographic integrity, runtime cache invalidation remain unmet. | TM-PLAT-004, TM-AGENT-001/009/012; R-004               |
| SEC-PLAT-007  | Phase 1; partial                                                   | 1.6/1.7 verify request schema, unknown-field, size-bound, semantic validation, and safe-error behavior on product routes.                                                                                                         | TM-PLAT-001/006/012; R-001                             |
| SEC-AGENT-003 | Phase 1; not implemented as written                                | Policy rules scope evaluation, but authenticated agent grants, audience/expiry, and tool enforcement are absent and excluded. Record as unmet; do not expand Phase 1 scope silently.                                              | TM-AGENT-001/002/004/007; R-013/R-016/R-019            |
| SEC-DATA-003  | Phase 1; partial                                                   | 1.6/1.7 test token/payload/error canaries on new routes and logs. Existing limited header redaction does not satisfy complete coverage.                                                                                           | TM-PLAT-006/007/008; R-006/R-007/R-008                 |
| SEC-TEST-002  | Phase 1; partial                                                   | Existing engine/lifecycle evidence plus 1.7 integrated authorization, lifecycle and denial tests. AI-score independence and runtime bypass tests remain out of scope.                                                             | TM-PLAT-004, TM-AGENT-001/012; R-004/R-013/R-024       |
| SEC-TEST-004  | Phase 1; not implemented for product inputs                        | 1.6/1.7 add malformed, unknown-field, boundary/oversize and relevant route-input tests. Fuzzing/SSRF for absent integrations remains deferred.                                                                                    | TM-PLAT-001/007/012, TM-AGENT-002/003/010; R-001/R-012 |
| SEC-TEST-001  | Requirement text says Phase 1.4; phase mapping table lists Phase 6 | Preserve this internal assignment discrepancy. Phase 1.4–1.7 evidence should cover current identity, role, membership, policy and tenant routes, but provider/session and future surfaces remain gaps.                            | TM-PLAT-002/003/010; R-002/R-003                       |
| SEC-OPS-001   | Phase 4; partial for lifecycle events                              | Phase 1 verifies lifecycle-event atomicity/attribution only. Comprehensive audit, integrity against privileged operators, and broad event coverage stay in Phase 4.                                                               | TM-PLAT-004/008/010, TM-AGENT-001/005; R-008/R-010     |
| SEC-PLAT-010  | Phase 10; not implemented                                          | Not a Phase 1 platform rate-limiting deliverable. Phase 1.5 separately blocks public self-service without onboarding abuse controls; resolve that release boundary without changing the existing assignment.                      | TM-PLAT-001/011, TM-AGENT-011; R-001/R-011/R-023       |

### Decisions and requirement conflicts for the exit reviewer

- **Tenant-creation limiter and proxy trust:** choose an abuse-control
  mechanism, configuration owner, budget/rationale, failure behavior, and
  deployment-specific proxy trust policy before self-service creation is
  enabled. The alternatives and required evidence are defined in Phase 1.6.
- **SEC-PLAT-010 assignment conflict:** the existing security-requirements
  table assigns general API/resource limits to Phase 10, while the Phase 1.5
  onboarding architecture makes an onboarding abuse boundary a release blocker
  before public self-service. This plan preserves both; the product/security
  owner must document which deployment surfaces are public and resolve the
  gate without silently changing the requirement assignment.
- **SEC-AGENT-003 scope conflict:** the existing requirement is assigned to
  Phase 1 and calls for authenticated, scoped agent grants, audience/expiry,
  and related enforcement. Those capabilities are explicitly outside this
  Phase 1 plan. Record it unmet; an authorized requirements owner must decide
  whether Phase 1 may exit with this P0 requirement open or approve a formal
  change. Do not imply it is satisfied by policy selectors.
- **SEC-PLAT-001 release gate:** Phase 1 identity foundations use configured
  bearer-token verification, but no provider is activated and session
  lifecycle/MFA are absent. The requirement's full P0 acceptance is not met.
  The reviewer must keep account-scoped exposure gated until its required
  controls are available or record an approved disposition; this plan does
  not waive it.
- **SEC-TEST-001 phase mapping discrepancy:** the requirement text says Phase
  1.4, but the phase-mapping table lists it under Phase 6. Preserve both
  recorded statements until the requirements owner resolves the mapping.

Risk references use the current [risk register](../security/security-risk-register.md);
threat references use the current [threat model](../security/threat-model.md).
The Phase 1.7 evidence matrix must expand this planning map into individual
acceptance claims with direct source and executed-test references.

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
7. Tenant-creation controls are explicit, fail closed, tested, and do not
   trust unconfigured forwarded headers.
8. The integrated PostgreSQL-backed success and denied flows verify state,
   authorization, and transactional events.
9. Documentation and requirements-to-test evidence reflect actual
   implementation; open risks and requirement gaps have owners/dispositions.
10. Limitations and later-phase work are explicit; no runtime enforcement,
    provider activation, MFA, comprehensive audit, or production-readiness
    claim is made without evidence.

An unmet release/security gate must remain visible and be dispositioned by an
authorized owner; this checklist is not permission to waive it.
