# ADR-0005: Fail-closed admission for self-service tenant creation

- **Status:** Proposed; requires product/security approval before implementation
- **Date:** 2026-11-30

## Context

The current `POST /v1/tenants` route requires a verified identity when
authentication is configured. The PostgreSQL repository checks that the
internal identity is active, then creates the tenant, initial owner
membership, and tenant-created event in one transaction. It has no separate
tenant-creation authorization policy, admission guard, durable quota, or
rate-limiting control. Authentication alone therefore permits unbounded
tenant creation for any active internal identity.

The current API configuration does not define tenant-creation controls. The
Fastify server uses default proxy behavior; forwarded client addresses must
not be trusted for admission decisions. Existing tenant-role permissions
govern actions within a tenant and are not a tenant-creation policy.

Phase 1.6 requires a fail-closed boundary but does not approve a quota value,
window, trusted-proxy topology, or self-service eligibility policy. The
existing requirements also place broader resource/rate controls in Phase 10.

**Current-state warning:** This proposal does not add a code-level
self-service disable switch. With authentication and persistence configured,
the existing endpoint permits any authenticated active internal identity to
create a tenant and become its initial owner. No admission guard or durable
tenant-creation quota currently exists. The existing endpoint is not protected
by the architecture proposed here; public deployment or exposure remains
blocked until the guard is explicitly approved, implemented, configured
fail-closed, and verified.

## Proposed decision

1. Self-service tenant creation is disabled by default. Configuring
   authentication must not enable tenant creation.
2. A dedicated tenant-creation authorization policy decides whether an active
   internal identity may create a tenant. A separate admission guard applies
   an explicit, approved durable per-identity budget. Neither decision derives
   from membership permissions for an already-existing tenant.
3. If self-service is explicitly enabled, startup must require a valid
   tenant-creation authorizer, admission implementation, and
   product/security-approved per-identity limit and time window. No numeric
   limit or duration is selected by this ADR. Missing or malformed
   configuration fails startup or leaves the route closed; it never falls
   back to unlimited creation.
4. Evaluate tenant-creation authorization and budget consumption in the same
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
5. A missing, unavailable, or exhausted guard fails closed. Guard/database
   unavailability returns a safe service-unavailable response; budget
   exhaustion returns a stable rate/limit response. A transaction failure
   rolls back both budget usage and all tenant writes.
6. Do not use caller-supplied IP data or forwarded headers for this control.
   If a future deployment-specific IP control is approved, establish and test
   an explicit trusted-proxy boundary first. Proxy trust does not replace the
   durable cross-replica admission state.
7. Keep self-service disabled until the owner approves eligibility, quota
   value, time window, configuration authority, exhaustion/recovery behavior,
   and rollout/backfill. An operator-controlled provisioning process is a
   possible interim alternative only after such a process is actually
   defined; the current repository does not implement one.
8. Proposed response mapping distinguishes feature-disabled
   (`403 TENANT_CREATION_DISABLED`), active identity not eligible
   (`403 TENANT_CREATION_NOT_AUTHORIZED`), exhausted budget
   (`429 TENANT_CREATION_LIMIT_REACHED`), unavailable authorizer/guard/store
   (`503 SERVICE_UNAVAILABLE`), and inactive identity at the
   transaction-time recheck (`401 UNAUTHENTICATED`). These are future
   contract outcomes, not current route behavior. The current API maps
   `TenantPostgresDenied` to `404 TENANT_NOT_FOUND`, including inactive
   identity denial; implementation must add explicit typed outcomes to
   distinguish the proposed cases.

This is a proposed architectural recommendation, not an accepted production
policy. Approval is blocked on the decisions below. The Phase 1 execution plan
and [policy API specification](../policy-api-v1.md) must continue to label it
as proposed and unimplemented.

## Consequences

- If approved and implemented, self-service must not become available by
  accident when authentication is configured. This ADR itself does not
  disable the current endpoint.
- The tenant API gains a distinct admission/authorization boundary; it does
  not reuse or broaden tenant membership permissions.
- Durable per-identity accounting is shared across API replicas and can be
  rolled back atomically with tenant creation.
- A new additive migration and PostgreSQL integration tests will be required
  if this recommendation is approved.
- Per-identity budgets do not stop identity farming or coordinated
  network-level abuse. A trusted-edge policy may be needed after a separate
  deployment review; no general platform-wide rate limiter is introduced.
- Until approval and implementation, operators must not expose the current
  self-service endpoint publicly. This recommendation does not switch it off
  in code. No current operator provisioning workflow should be presumed.

## Required decisions before approval

- Which verified active identities are eligible to create tenants, and who
  authorizes that eligibility policy?
- What per-identity limit and time window are justified by onboarding needs
  and abuse analysis? Who owns changes to those values?
- How should existing tenant-created events seed usage accounting, and how
  should events from legacy or operator-created tenants be treated?
- What are the retry, lock-contention, quota-exhaustion, and recovery
  behaviors?
- Is an operator-controlled provisioning workflow required before
  self-service can be enabled?
- Does a deployment require trusted-edge IP controls in addition to the
  durable application guard? If so, which exact proxy hops/CIDRs are trusted,
  and how are forwarded-header spoofing tests maintained?
- What tenant-creation idempotency behavior is required for a client timeout
  after commit? The current route has no idempotency mechanism; an admission
  quota does not prevent duplicate tenant creation. The separate
  [ADR-0006 idempotency proposal](ADR-0006-durable-api-idempotency.md) and its
  [detailed design](../idempotency-v1.md) remain Proposed and unimplemented;
  they do not approve or enable this admission policy.
- How will this narrow Phase 1.6 release gate be reconciled with
  `SEC-PLAT-010` remaining assigned to Phase 10 without silently changing
  that requirement's assignment?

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
