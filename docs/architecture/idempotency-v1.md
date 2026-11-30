# Durable API idempotency v1 — proposed design

- **Status:** Proposed architecture; not approved or implemented.
- **Date:** 2026-11-30
- **Roadmap:** Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails.

This design proposes durable duplicate-creation protection for policy and
tenant creation. It does not claim that either endpoint currently supports an
idempotency key. Phase 1.6 is IN PROGRESS with Tasks 01–05 (protected policy
read APIs) accepted; Task 06, durable idempotency, remains unimplemented.
Phase 1.7 remains NOT STARTED. See the
[policy API specification](policy-api-v1.md), [ADR-0005](decisions/ADR-0005-tenant-creation-admission-guard.md),
and [ADR-0006](decisions/ADR-0006-durable-api-idempotency.md).

## 1. Current implementation and guarantees

- `PolicyManagementService.createPolicy` generates a policy ID and writes the
  aggregate, first version, and successful lifecycle event through one
  `PolicyRepository.transact` callback. The PostgreSQL adapter uses an explicit
  `BEGIN`/`COMMIT` transaction. No key, deduplication record, or replay
  contract exists.
- `TenantPostgresRepository.createTenant` writes the tenant, initial owner
  membership, and tenant-created event in one transaction. It generates a
  tenant ID itself. No key, deduplication record, or replay contract exists.
- Existing PostgreSQL migrations are numbered through `0007`. Applied
  migration files are checksum-verified and must not be edited.
- A database connection loss around `COMMIT` can leave the client unsure
  whether the transaction committed. Existing domain revisions do not resolve
  that uncertainty for generated-ID creation.
- Tenant creation remains subject to ADR-0005. No idempotency design enables
  self-service creation, authorizes tenant creation, provides an admission
  guard, or replaces membership authorization.

## 2. Proposed key and request identity

Require exactly one `Idempotency-Key` header on each create request once the
contract is implemented. Proposed format:

- 22–128 ASCII characters from `[A-Za-z0-9_-]`; maximum length is 128.
- Clients generate at least 128 bits of cryptographically secure randomness.
  Length and alphabet checks do not prove entropy.
- Keys are case-sensitive. Reject an absent, repeated, comma-joined, empty,
  whitespace-padded, or malformed value with `400 INVALID_IDEMPOTENCY_KEY`.
- Never treat a key as authentication, authorization, a tenant selector, or
  evidence of identity. Never log the raw key.

The trusted principal is the internal identity ID derived from verified
server-side authentication. Never accept caller-supplied actor identity,
tenant membership, role, or permission as part of key scope or authorization.

Scope uniqueness as follows:

| Operation     | Uniqueness scope                                                                                                                                |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Policy create | `policy.create.v1` + authenticated internal identity ID + authorized tenant ID + key fingerprint                                                |
| Tenant create | `tenant.create.v1` + authenticated internal identity ID + key fingerprint; tenant scope is platform-level because the tenant does not yet exist |

Use operation-specific namespaces/tables so the same random key can be used
for different operations or policy tenants without collision. A duplicate
within one scope is the same logical operation. Do not include an untrusted
caller-supplied actor or tenant membership claim.

Store a domain-separated SHA-256 fingerprint of the high-entropy key, not the
raw key. The request digest is a separate HMAC-SHA-256 over the canonical
request and uses a server-held, versioned digest key. This keyed digest avoids
making low-entropy or guessable request fields testable through an offline
dictionary against the database. All serving replicas must use the same
configured key ring. Missing digest-key configuration fails create requests
closed with a generic `503`; there is no unhashed or unkeyed fallback. Store
the digest key identifier, never the secret. Retain each old digest key while
any corresponding record remains, or require an approved migration strategy
before retiring it. Do not log request digests.

Build the request digest from the API operation/version and the validated,
normalized command that determines the new resource:

1. Parse JSON, reject unknown fields, and apply only defaults that the
   operation actually applies.
2. Canonicalize the resulting JSON value using RFC 8785 JSON Canonicalization
   Scheme, then compute the HMAC-SHA-256 digest.
3. Preserve array order. Do not apply generic Unicode normalization or
   reorder arrays: only normalize values where the validated domain contract
   explicitly defines those transformations.
4. Omitted optional fields and explicit values are equivalent only when
   validation and the operation normalize them to the same command (for
   example, tenant description omission currently becomes `null` at
   persistence). Otherwise they produce different digests.
5. Bind policy tenant scope and verified identity in the storage uniqueness
   scope; bind the API operation/version in the digest domain. Bind all
   normalized body fields that affect creation. Do not hash authorization
   claims or transient headers.

The API must enforce the approved maximum request-body size before retaining
or canonicalizing input. The current API configuration does not define an
idempotency-specific request-size policy; a size limit and its owner decision
are required before implementation. Do not persist the submitted body.

## 3. Persistence architecture

### Decision recommendation: operation-specific PostgreSQL records

Two approaches were considered:

- **One shared idempotency table/repository:** shares indexes and replay code,
  but mixes a tenant-scoped policy operation with pre-tenant, identity-scoped
  tenant creation. It requires complex nullable/platform scope handling,
  distinct RLS policies, and different result foreign keys.
- **Operation-specific records:** separate policy-create and tenant-create
  records use the same PostgreSQL database and shared canonicalization,
  fingerprint, and response rules, but retain each repository's transaction,
  authorization, tenant scope, and RLS boundary.

Recommend operation-specific tables and repository transaction methods in
the existing PostgreSQL repositories. Do not create a standalone idempotency
service or external cache. The existing policy and tenant repositories own
separate transaction callbacks; the record must be written using the same
database connection and transaction as its corresponding resource creation.
Pure application helpers for canonicalization and digest computation may be
shared, but may not own or commit a separate transaction.

The forward migration should add logical records with:

- A tenant-scoped policy-create record keyed uniquely by tenant ID, verified
  internal identity ID, and key fingerprint; store the request digest/key ID,
  policy ID, first version number, and creation timestamp. Reference the
  tenant and verified internal identity with the corresponding foreign keys.
- A platform-scoped tenant-create record keyed uniquely by verified internal
  identity ID and key fingerprint; store the digest/key ID, generated tenant
  ID, and creation timestamp. Reference the verified internal identity with
  its foreign key.
- Foreign keys to the resulting policy aggregate/tenant, deferred until
  commit so the reservation can be inserted before the resource in the same
  transaction. Use `ON DELETE RESTRICT` consistent with existing lifecycle
  data; do not make a resource deletion possible through idempotency cleanup.
- Constraints ensuring only a complete successful result can commit. A
  reservation with no resource outcome exists only uncommitted inside the
  creating transaction; it must never be visible as a durable `pending`
  result.
- Forced RLS and explicit least-privilege grants. Policy records must be
  scoped to both the transaction-local tenant and verified identity settings.
  Tenant-create records must be scoped to the verified identity setting and
  must not depend on a tenant setting that does not exist until creation.
  RLS is defense in depth: transaction-local settings are set by the
  application role and are not proof of identity. Application authorization
  remains mandatory.
- Uniqueness indexes for each exact scope above, plus only the operational
  indexes justified by query and cleanup plans. Parameterize all database
  queries.

Add repository transaction operations that reserve and resolve the key and
persist its outcome inside the existing transaction. For policy creation,
these belong on the transaction-scoped policy repository port and must share
the transaction that authorizes `policy:create` and writes the policy,
version, and lifecycle event. For tenant creation, add equivalent narrow
operations to the tenant repository transaction; do not expose a raw
`PoolClient` to services or route handlers. Tenant admission consumption,
where separately approved under ADR-0005, shares that same transaction.

The key record should contain only the key fingerprint, keyed request digest
and key ID, trusted scope identifiers, stable resource reference, and minimal
timestamps. Do not store raw keys, full request bodies, tokens, authorization
claims, full HTTP response bodies, or policy definitions in idempotency
records.

## 4. Transaction and concurrency contract

For either operation, the transaction follows this sequence:

1. Authenticate and derive the active internal identity from verified server
   context. Validate the request and key and compute the canonical digest
   before database writes.
2. Begin the existing PostgreSQL transaction. Recheck current authorization
   in that transaction before looking up or returning a stored outcome.
3. Generate a candidate resource ID and insert the complete key/scope/digest/
   resource-reference record. Its resource foreign key is deferred until
   commit. The unique constraint serializes identical scoped keys.
4. If the reservation is new, perform only that operation's creation work.
   Policy creation persists the aggregate, version 1, and successful
   lifecycle event. Tenant creation rechecks active identity and the approved
   tenant-creation authorization/admission path, then persists tenant, owner
   membership, event, and idempotency record atomically.
5. Commit all writes together. Any exception, denied admission, conflict, or
   failed lifecycle event rolls back the resource, event, budget consumption,
   and key record.

The candidate ID generated by a losing concurrent request is discarded and
never disclosed. A unique-index conflict must not be treated as success until
the existing committed record is read and its digest and current authorization
are checked. Database uniqueness remains the correctness boundary across
replicas.

An uncommitted reservation is invisible to other transactions. A concurrent
same-key request waits on the uniqueness conflict:

- If the first transaction commits, the second resolves the committed row and
  follows replay or key-mismatch behavior.
- If the first transaction rolls back, the waiting request may reserve the
  key and become the first creator.
- Set a finite, transaction-local PostgreSQL lock wait for reservation
  conflicts. Its value must be selected and approved as an operational
  decision; none is chosen here. If that specific reservation wait expires,
  roll back and return `409 IDEMPOTENCY_REQUEST_IN_PROGRESS` without a
  resource reference. Include `Retry-After` only if a reliable retry interval
  is configured. Do not confuse unrelated database lock failures with this
  response; unclassified persistence failures return `503`.

The existing repositories already commit resource and corresponding lifecycle
event atomically. Idempotency outcome must join—not replace—that guarantee.
A completed idempotency record without its resource/event, or a resource/event
without its record, must be impossible after commit.

## 5. Replay and error contract

Do not store or promise the original HTTP response snapshot. Store a stable
resource reference and return the following proposed behavior:

| Case                                                        | Proposed response                                                                                                                                                                                                                                                                                                        |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A. First successful request                                 | Existing create response: `201 Created`, its normal response body, and `Location`. Commit resource, lifecycle event, tenant admission consumption if applicable, and idempotency outcome atomically.                                                                                                                     |
| B. Repeated key and same canonical request                  | `200 OK`, `Idempotency-Replayed: true`, and a minimal body containing the stable resource URI/reference only. Do not repeat the original policy definition or tenant snapshot. The caller follows the reference with an ordinary authorized `GET`, which returns current state, not the original creation-time snapshot. |
| C. Same scoped key, different canonical request             | `409 IDEMPOTENCY_KEY_REUSED`, generic envelope, no resource identifier or stored body. Do not mutate state or consume a tenant admission budget.                                                                                                                                                                         |
| D. Same key while first request is executing                | Wait on the unique reservation up to the approved lock wait. If it commits, return case B or C. If it rolls back, this request may become case A. If the wait expires, return `409 IDEMPOTENCY_REQUEST_IN_PROGRESS` with no resource details.                                                                            |
| E. Client retries after commit but acknowledgement was lost | The committed resource and outcome are both present. After fresh authentication and authorization, same key/body returns case B; a changed body returns case C. If the database is unavailable, fail closed with `503` and resolve only after availability returns.                                                      |
| F. Retry after failed/rolled-back transaction               | No durable key outcome, resource, successful event, or tenant budget consumption remains. A retry may become a new first request and return case A, or receive the current validation/authorization/admission failure. Deterministic errors are not cached as successful outcomes.                                       |

Policy replay must revalidate the current authenticated internal identity,
active tenant membership, and current `policy:create` permission inside the
same transaction. Before returning a resource reference, also require current
`policy:read` authorization for that resource; if no longer visible or
cross-tenant, use the normal non-enumerating `404` behavior. Do not broaden
the existing role/permission matrix.

Tenant-create replay must revalidate the current active internal identity and
the current dedicated tenant-creation authorization policy. It must also
verify current active membership and `tenant:read` access to the stored
tenant before returning its reference; inaccessible/revoked/cross-tenant
results are not disclosed. A replay must not consume the admission budget a
second time. The admission decision and tenant-creation authorization remain
separate from membership authorization and from the idempotency mechanism.

Malformed key or request: `400`. Authentication and policy authorization use
the current policy API contract. Key mismatch and bounded in-progress wait:
`409`. Admission exhaustion for a new tenant operation: the separately
approved ADR-0005 response (proposed `429`). Digest configuration,
authentication/authorization dependency, or PostgreSQL unavailability:
generic `503`, no fallback to unprotected creation. Never return internal SQL,
keys, digests, stored policy content, or whether another principal owns a
matching key.

## 6. Retention and cleanup

No retention duration is selected or approved by this design.

Alternatives:

1. **Finite replay retention:** reduces storage but ends the duplicate
   prevention guarantee after expiry. Reusing an expired key could create a
   second resource unless a tombstone remains. Clients must know the expiry
   contract and must never intentionally recycle keys.
2. **Permanent compact outcome/tombstone:** preserves same-key duplicate
   prevention and stable replay for the resource lifetime, but storage grows
   with successful creates and old digest-key material may need to remain
   available.

Recommend retaining the minimal successful outcome/tombstone for the lifetime
of the created resource, with no automatic deletion in the first
implementation. Existing policy and tenant schemas restrict resource deletion;
therefore this avoids a hidden expiry window and makes uncertain-commit retries
reliable. This is a recommendation, not an approved retention policy. The
product owner and security owner must approve retention and client retry
expectations; the database/platform owner must approve capacity monitoring,
backup, key rotation, and any cleanup procedure. If finite retention is later
approved, explicitly define the end of the guarantee and require cleanup to
serialize with reservation on the same unique scope. Cleanup must never delete
a live or uncommitted reservation or silently allow reuse during the approved
active period.

Measure record count, growth rate, lock wait/timeout, conflict rate, replay
rate, and digest-key age without logging keys, digests, request bodies, or
resource content. Alert thresholds and retention-related operational
procedures require owner approval. Do not use a general platform-wide
rate-limiting system for this feature.

## 7. Migration, rollout, and backfill

- Add a new additive migration after `0007` (next sequence `0008` if no
  migration is added before implementation). Never edit applied migration
  history. Migration must be transactional and covered by the existing
  checksum/advisory-lock migration runner.
- The new tables have no historical request keys to backfill: previous
  policy and tenant creation requests did not carry them. Existing resources
  remain valid but cannot be retroactively associated with a client key.
  Tenant quota-event backfill is a separate ADR-0005 concern.
- Roll out schema before code that requires it. Enable create idempotency only
  after every serving instance uses the new transaction contract. No mixed
  old/new writer period may expose a route that bypasses reservation. Missing
  tables, digest configuration, or required transaction methods fail closed;
  never fall back to a create without idempotency.
- Before enabling tenant creation, separately approve and implement ADR-0005's
  fail-closed creation authorizer and admission guard. Idempotency does not
  protect against identity farming or authorize self-service.

## 8. Required verification

Add unit and PostgreSQL integration tests for both operations covering:

- First create stores exactly one resource, successful lifecycle event, and
  outcome in one transaction.
- Same key and canonical request replays one stable resource reference;
  property-order equivalence hashes identically, while a changed semantic
  field returns `409` without writes.
- Missing, malformed, repeated, and overlong keys are rejected as specified.
  Tests verify that clients can supply opaque random keys but do not claim the
  server can prove entropy; request-size and strict-schema boundaries are
  tested.
- Two simultaneous identical requests across independent repository
  connections produce one resource/event and one create plus one replay (or
  one bounded in-progress response); simultaneous differing bodies produce
  one create and one generic mismatch.
- A winning transaction rollback lets a waiter safely become the creator.
  Inject failure between resource, event, and outcome writes and verify full
  rollback.
- Simulate connection/acknowledgement loss after commit, then retry and
  confirm replay; simulate rollback and confirm retry can create once.
- Current membership/permission, identity status, tenant-creation
  authorization, and tenant-read access are rechecked on replay. Revoked,
  suspended, inactive, cross-tenant, and unauthorized callers cannot retrieve
  stored resource references.
- Tenant admission is consumed only for a newly reserved create and commits
  or rolls back atomically with the tenant. A replay does not consume quota.
- RLS, unique constraints, key scope separation across principal/tenant/
  operation, digest-key rotation behavior, lock timeout classification, and
  database unavailability all fail closed.
- Logs and errors contain no raw key, request body, digest, token, or sensitive
  resource content.

## 9. Decisions required before implementation

Approval is required from:

- **Product owner:** exact client retry guarantee, finite or resource-lifetime
  retention, replay response/reference shape, tenant creation retry behavior,
  and whether legacy clients may call create without keys.
- **Security owner:** scope and entropy requirements, digest-key custody and
  rotation, request canonicalization, replay authorization, and whether
  retaining key fingerprints/outcomes for the resource lifetime is acceptable.
- **API/product owner:** maximum request-body size and treatment of duplicate
  JSON/header fields.
- **Database/platform owner:** migration/RLS/grants, reservation lock-wait
  duration, capacity/monitoring, cleanup/backup, and digest-key rollout.
- **Tenant provisioning owner:** tenant-creation authorization and admission
  approval under ADR-0005. Membership permissions do not make this decision.

Until these decisions are approved and the migration, repository/service
integration, and tests are implemented, this document is a proposal only.
Neither current policy creation nor current tenant creation has durable
idempotency protection.

## References

- [ADR-0002 — Separate policy lifecycle management from evaluation](decisions/ADR-0002-policy-management-boundary.md)
- [ADR-0003 — PostgreSQL for durable policy lifecycle persistence](decisions/ADR-0003-postgresql-policy-persistence.md)
- [ADR-0004 — External JWT identity and database-backed tenant authorization](decisions/ADR-0004-identity-and-authorization.md)
- [ADR-0005 — Fail-closed admission for self-service tenant creation](decisions/ADR-0005-tenant-creation-admission-guard.md)
- [ADR-0006 — Durable API idempotency records](decisions/ADR-0006-durable-api-idempotency.md)
- [Protected policy API v1](policy-api-v1.md)
- [Phase 1 execution and acceptance plan](../roadmap/phase-1-security-core-plan.md)
