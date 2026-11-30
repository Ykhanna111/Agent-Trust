# ADR-0006: Durable idempotency for generated-ID API creation

- **Status:** Proposed; requires product, security, and database/platform approval
- **Date:** 2026-11-30

## Context

The proposed Phase 1.6 policy API includes policy creation with server-generated
IDs; the policy creation route is not implemented.
The existing tenant API also creates server-generated tenant IDs. The current
policy repository transaction atomically writes a policy aggregate, its first
version, and lifecycle event. The current tenant repository transaction
atomically writes a tenant, initial owner membership, and tenant-created event.
Neither flow accepts or stores an idempotency key.

A client can lose the response after commit and repeat a create, producing a
second resource. In either repository, a connection error near commit can
leave the caller uncertain whether the transaction committed. Existing policy
revision checks apply to mutations of known resources and do not resolve this
generated-ID creation ambiguity. A tenant admission quota (proposed separately
in ADR-0005) does not prevent duplicate creation.

## Proposed decision

1. Add durable idempotency for policy create and tenant create only. This ADR
   does not authorize either endpoint or enable tenant self-service.
2. Use operation-specific PostgreSQL records in the same database and
   transaction as each resource, its successful lifecycle event, and—only for
   a new tenant creation—any separately approved admission consumption.
3. Scope policy keys by operation, verified internal identity, tenant, and
   key fingerprint. Scope tenant keys by operation, verified internal
   identity, and key fingerprint because the target tenant does not yet exist.
   A key is never authentication or authorization.
4. Store a domain-separated SHA-256 fingerprint of a client-generated,
   high-entropy key; do not store or log the raw key. Store a keyed
   HMAC-SHA-256 digest of the validated and normalized request, with a
   versioned digest-key identifier. Missing digest-key configuration fails
   closed. Do not store request bodies or full HTTP responses.
5. Serialize same-scope requests with unique constraints. A successful
   resource, lifecycle event, and minimal idempotency outcome commit together
   or none commit. An uncommitted reservation is not externally visible. A
   bounded reservation-lock wait may return a generic `409` in-progress
   response; its duration requires an operational decision.
6. On same-key/same-request retry, revalidate current authentication and
   authorization and return `200` with a stable resource reference, not a
   replayed creation-time snapshot. Require a subsequent ordinary authorized
   GET for current state. Same key with a different canonical request returns
   `409 IDEMPOTENCY_KEY_REUSED`, without a resource reference.
7. Prefer retaining a minimal successful outcome/tombstone for the lifetime
   of its resource, without automatic cleanup in the first implementation.
   This preserves deduplication but grows storage and has digest-key retention
   implications. No retention duration or cleanup policy is approved here.
8. Add an additive forward migration after the current migration sequence;
   never modify applied migration history. Existing resources have no
   historical idempotency keys and cannot be backfilled.

The detailed proposed contracts, transaction behavior, replay authorization,
logical record fields, operational alternatives, and verification plan are in
[Durable API idempotency v1](../idempotency-v1.md).

## Consequences

- Policy authorization and policy lifecycle/event writes remain inside the
  existing `PolicyRepository.transact` boundary. The repository transaction
  port requires narrow idempotency reservation/resolution support.
- Tenant identity verification, the separately approved tenant-creation
  authorizer/admission guard, tenant, initial owner membership, event, and
  idempotency outcome must use the same tenant repository transaction.
- Operation-specific tables preserve the distinct tenant-scoped policy RLS
  and pre-tenant identity-scoped creation boundaries. Shared pure
  canonicalization/fingerprint code is acceptable; an independent transaction
  service, Redis, and external idempotency dependency are not selected.
- Failed or denied transactions leave no successful key outcome and may be
  retried. Admission failure cannot consume budget or reserve a key.
- Replays reveal only a stable reference and only after current authorization.
  They do not prove identity or preserve access after membership revocation.
- Retention, digest-key custody/rotation, request-size limits, lock-wait
  duration, client compatibility, replay response details, cleanup, and
  monitoring remain explicit approval decisions.
- Until implementation and verification, the current policy and tenant create
  routes have no durable idempotency protection. ADR-0005 remains Proposed,
  and public exposure of self-service tenant creation remains blocked.

## Alternatives considered

- **No idempotency:** rejected for generated-ID create operations because an
  ambiguous commit acknowledgement can cause duplicate resources.
- **One shared table/repository:** not recommended; policy records are
  tenant-scoped while tenant-create records exist before a tenant scope and
  require identity-scoped RLS. A shared table complicates security policies
  and ownership for little benefit.
- **Operation-specific PostgreSQL records:** recommended; each record joins
  its operation's existing transaction and RLS boundary, while small pure
  helpers can share canonicalization rules.
- **In-memory deduplication:** rejected because it cannot coordinate API
  replicas, survive restarts, or resolve commit uncertainty.
- **Redis or a separate idempotency service:** not selected. It would create
  a second consistency boundary and could not atomically commit with the
  existing PostgreSQL resource and lifecycle event without distributed
  transactions.
- **Persist and replay the entire HTTP response:** rejected for unnecessary
  sensitive-data retention and stale snapshots. A stable authorized resource
  reference is sufficient for reconciliation.
- **Finite automatic expiry:** not selected by default because deleting the
  only deduplication record permits an old key to create a duplicate. A
  finite policy requires explicit approval and a documented end to the
  guarantee.

## Required decisions before approval

- Product: exact retention/retry guarantee, replay response/reference shape,
  legacy-client behavior, and whether any finite retention is acceptable.
- Security: key scope/entropy, request canonicalization, replay authorization,
  HMAC key custody/rotation, and acceptable lifetime storage.
- API/product: maximum request-body size, strict duplicate-header/JSON
  behavior, and compatibility requirements.
- Database/platform: migration and RLS/grants, lock-wait duration,
  capacity/monitoring, backup, cleanup, and key-rotation procedures.
- Tenant provisioning: separate eligibility and durable admission policy
  approval under ADR-0005; idempotency does not satisfy those controls.

## References

- [ADR-0002 — Separate policy lifecycle management from evaluation](ADR-0002-policy-management-boundary.md)
- [ADR-0003 — PostgreSQL for durable policy lifecycle persistence](ADR-0003-postgresql-policy-persistence.md)
- [ADR-0004 — External JWT identity and database-backed tenant authorization](ADR-0004-identity-and-authorization.md)
- [ADR-0005 — Fail-closed admission for self-service tenant creation](ADR-0005-tenant-creation-admission-guard.md)
- [Durable API idempotency v1](../idempotency-v1.md)
