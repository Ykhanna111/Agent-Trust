# ADR-0005: Fail-closed admission for self-service tenant creation

- **Status:** Accepted — disabled-by-default architecture only; admission
  controls and self-service enablement are not approved or implemented
- **Date:** 2026-11-30
- **Product-owner approval:** 2026-12-05 (disabled-by-default architecture
  boundaries below)

## Context

When this ADR was drafted, `POST /v1/tenants` required a verified identity
when authentication was configured. The PostgreSQL repository checks that
the internal identity is active, then creates the tenant, initial owner
membership, and tenant-created event in one transaction. That implementation
had no separate tenant-creation authorization policy, admission guard, durable
quota, or rate-limiting control. Authentication alone therefore permitted
unbounded tenant creation for any active internal identity.

The current API configuration does not define tenant-creation controls. The
Fastify server uses default proxy behavior; forwarded client addresses must
not be trusted for admission decisions. Existing tenant-role permissions
govern actions within a tenant and are not a tenant-creation policy.

The product owner approved the disabled-by-default boundary on 2026-12-05.
No quota value, window, trusted-proxy topology, administrator workflow,
historical-usage reconciliation, rollout cohort, or self-service eligibility
policy has been approved. The existing requirements place broader
resource/rate controls in Phase 10.

**Current-state warning:** The API now authenticates `POST /v1/tenants` and
then returns `403 TENANT_CREATION_DISABLED`; no configuration enables
self-service creation. This hard-disabled route is an interim fail-closed
boundary, not an admission guard. No admission guard or durable tenant-creation
quota exists. Public deployment or exposure of self-service creation remains
blocked until the guard is explicitly approved, implemented, configured
fail-closed, and verified.

## Approved architecture boundary and future design

The following architecture boundaries are **approved by the product owner on
2026-12-05**. This acceptance does not approve admission-control
implementation, tenant self-service activation, quota values, or any rollout.

1. Self-service tenant creation is disabled by default. Configuring
   authentication must not enable tenant creation.
2. The current hard-disabled route remains in place until the admission
   controls below are implemented and independently verified. No missing
   configuration, authentication fallback, or caller-supplied field may
   enable tenant creation.
3. Future eligibility must use a server-side, authenticated and auditable
   authority. It is separate from existing-tenant membership permissions.
4. Durable admission budgets and quota controls are required before
   enablement. Eligibility, quotas, recovery/backfill, operational ownership,
   and rollout must fail closed.
5. Do not select or implement invented numerical quota values. Do not trust
   forwarded IP headers without an explicitly reviewed proxy trust boundary.
6. Tenant-create idempotency is excluded from the approved initial scope of
   ADR-0006 and must not be implemented under that scope.

The following are design requirements for any future implementation, subject
to the unresolved operational decisions listed below:

1. If self-service is later approved, startup must require a valid
   tenant-creation authorizer, admission implementation, and
   product/security-approved per-identity limit and time window. Missing or
   malformed configuration fails startup or leaves the route closed; it never
   falls back to unlimited creation.
2. Evaluate tenant-creation authorization and budget consumption in the same
   PostgreSQL transaction as active-identity verification, tenant creation,
   initial owner membership, and the tenant-created event. The authorizer
   receives the verified internal identity ID and a narrow transaction-scoped
   capability; it must not treat JWT or cached membership claims as authority.
   The transaction rechecks active identity under the existing row-locking
   boundary. The authoritative eligibility source, its transaction/locking or
   versioning behavior, and failure semantics must be approved before
   self-service can be enabled. Add a new forward migration for durable usage
   state, including a reviewed backfill strategy for existing tenant-creation
   events. Do not rewrite applied migration history.
3. A missing, unavailable, or exhausted guard fails closed. Guard/database
   unavailability returns a safe service-unavailable response; budget
   exhaustion returns a stable rate/limit response. A transaction failure
   rolls back both budget usage and all tenant writes.
4. Do not use caller-supplied IP data or forwarded headers for this control.
   If a future deployment-specific IP control is approved, establish and test
   an explicit trusted-proxy boundary first. Proxy trust does not replace the
   durable cross-replica admission state.
5. Proposed response mapping distinguishes feature-disabled
   (`403 TENANT_CREATION_DISABLED`), active identity not eligible
   (`403 TENANT_CREATION_NOT_AUTHORIZED`), exhausted budget
   (`429 TENANT_CREATION_LIMIT_REACHED`), unavailable authorizer/guard/store
   (`503 SERVICE_UNAVAILABLE`), and inactive identity at the
   transaction-time recheck (`401 UNAUTHENTICATED`). These are future
   contract outcomes, not current route behavior. The current API maps
   `TenantPostgresDenied` to `404 TENANT_NOT_FOUND`, including inactive
   identity denial; implementation must add explicit typed outcomes to
   distinguish the proposed cases.

The disabled-by-default boundary is accepted. Admission-control code,
self-service activation, and its operational policy remain unimplemented and
unapproved. The Phase 1 execution plan and
[policy API specification](../policy-api-v1.md) must distinguish this accepted
boundary from the unimplemented admission system.

## Consequences

- Self-service must not become available by accident when authentication is
  configured. The current API endpoint is hard-disabled; this ADR does not
  authorize enabling it.
- The tenant API gains a distinct admission/authorization boundary; it does
  not reuse or broaden tenant membership permissions.
- Durable per-identity accounting is shared across API replicas and can be
  rolled back atomically with tenant creation.
- A new additive migration and PostgreSQL integration tests will be required
  before any approved admission implementation can be enabled.
- Per-identity budgets do not stop identity farming or coordinated
  network-level abuse. A trusted-edge policy may be needed after a separate
  deployment review; no general platform-wide rate limiter is introduced.
- Until the admission policy is approved and implemented, operators must not
  expose the current self-service endpoint publicly. The API route is
  currently hard-disabled with `403 TENANT_CREATION_DISABLED`; this is not an
  implemented admission guard. No current operator provisioning workflow
  should be presumed.

## Unresolved operational decisions before implementation or enablement

See the [Phase 1 blocker decision packet](../../roadmap/phase-1-blocker-decision-packet.md)
for alternatives, failure behavior, tests, and acceptance criteria. The
disabled-by-default boundary is approved; these specific decisions remain
open.

- Which verified active identities are eligible to create tenants, what
  server-side authority establishes this, and who owns its authenticated,
  auditable changes?
- What per-identity limit and time window are justified by onboarding needs
  and abuse analysis? The numerical values are not approved; who owns changes?
- How should existing tenant-created events seed usage accounting, and how
  should events from legacy or operator-created tenants be reconciled?
- What are the retry, lock-contention, quota-exhaustion, and recovery
  behaviors?
- Who owns operations, configuration changes, monitoring, recovery, and
  exceptions? Is a controlled administrator workflow required?
- Which rollout/cohort and rollback procedure apply? No rollout cohort is
  approved.
- Does a deployment require trusted-edge IP controls in addition to the
  durable application guard? If so, which exact proxy hops/CIDRs are trusted,
  and how are forwarded-header spoofing tests maintained? No proxy topology
  is approved.
- Tenant-create idempotency remains excluded from the approved initial
  ADR-0006 scope. Any future request to add it requires a separate product
  decision; it is not authorized by this ADR's disabled-by-default approval.
- The approved minimum resource-consumption prerequisite before Phase 7
  commercial release is recorded separately from `SEC-PLAT-010`, which
  remains assigned to Phase 10; this ADR does not reassign the requirement.

## Alternatives considered

- **Authentication-only self-service:** rejected because authentication does
  not bound tenant creation volume.
- **In-memory or per-process counter:** rejected because it is not durable or
  consistent across replicas and can fail open after restart or outage.
- **IP-only control:** not selected because the application has no explicit
  trusted-proxy boundary and forwarded headers are spoofable without one.
- **Operator-only provisioning:** viable as an interim product policy, but no
  operator route or workflow exists in the current repository. It must not be
  described as implemented.
- **General platform-wide rate-limiting service:** deferred; it is outside
  Phase 1.6 scope.

## References

- [ADR-0004 — External JWT identity and database-backed tenant authorization](ADR-0004-identity-and-authorization.md)
- [Phase 1 execution and acceptance plan](../../roadmap/phase-1-security-core-plan.md)
- [Phase 1.6 protected policy API specification](../policy-api-v1.md)
- [ADR-0006 — Durable API idempotency records](ADR-0006-durable-api-idempotency.md)
- [Durable API idempotency v1](../idempotency-v1.md)
- `SEC-PLAT-001`, `SEC-PLAT-002`, `SEC-PLAT-010`, `SEC-TEST-001`,
  `SEC-TEST-002`, `SEC-TEST-004`; `TM-PLAT-001/002/003/011`;
  `R-001/R-002/R-003/R-011`
