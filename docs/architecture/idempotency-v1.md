# Durable API idempotency v1 — approved architecture and implementation status

- **Status:** Policy-create-only architecture approved on 2026-12-05.
  Task 06.2 independent final audit is ACCEPTED WITH FOLLOW-UP. The
  independent rerun passed 57 focused helper/API tests across four test files;
  route-level integration findings are resolved. Earlier PostgreSQL 17.12
  Task 06.5 implementation-run evidence remains 37 integration tests and 165
  full-suite tests passed, zero skipped; that evidence was not rerun during
  this independent review because database credentials and variables were
  unavailable.
  Task 06.3 independent audit disposition is Accept with Follow-up. Task 06.4
  implementation's independent audit disposition is Accept with Follow-up
  (2026-12-11), with the LOW PostgreSQL 17 `ProcessInterrupts` compatibility
  follow-up retained. Task 06.5 final integration evidence is complete with a
  recommendation of ACCEPT WITH FOLLOW-UP; external operational sign-offs
  remain pending.
- **Date:** 2026-11-30
- **Roadmap:** Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails.

The approved initial scope is durable duplicate-creation protection for policy
creation only. Tenant-create idempotency is deferred and excluded; it requires
a separate product-owner decision and ADR update. The protected policy-create
route now supports the approved idempotency contract; other mutation routes
remain unimplemented. Phase 1.6 remains IN PROGRESS with Tasks 01–05 accepted,
Task 06.3 and 06.4 audits accepted with follow-up, and Task 06.5 evidence
complete with a recommendation of ACCEPT WITH FOLLOW-UP. Phase 1.7
remains IN PROGRESS; acceptance is blocked. See the
[policy API specification](policy-api-v1.md), [ADR-0005](decisions/ADR-0005-tenant-creation-admission-guard.md),
and [ADR-0006](decisions/ADR-0006-durable-api-idempotency.md).

## 1. Current implementation and guarantees

Task 06.2 currently provides pure, independently tested helpers for:

- strict `Idempotency-Key` validation that fingerprints the raw header value
  internally and returns only a domain-separated SHA-256 fingerprint;
- duplicate-aware JSON syntax preflight that rejects every repeated decoded
  property name, including duplicates with identical values, followed by
  lossless numeric parsing and existing `PolicyActionInputSchema` validation;
- RFC 8785 canonicalization that accepts unknown runtime input, validates it
  with `PolicyActionInputSchema`, verifies the validated output is plain
  JSON-compatible data, and canonicalizes only that output;
- injectable, versioned HMAC-SHA-256 request digests and key-ring parsing;
- an explicit 1 MiB (1,048,576-byte) Fastify request-body limit.

The `POST /v1/tenants/:tenantId/policies` route uses these helpers through a
narrow Fastify parser scope that retains raw UTF-8 bytes until duplicate-aware
parsing. The route/service path uses migration `0008` and the existing
`PolicyRepository.transact` callback for authorization, reservation, policy,
version, lifecycle event, outcome completion, and commit. Tenant-create
idempotency remains excluded from the approved scope.

The public key helper accepts an untrusted header value and returns only its
fingerprint. It does not expose, persist, or log the raw key. The duplicate
preflight decodes each JSON property-name token with JSON string semantics and
tracks decoded names independently for each object before lossless numeric
parsing. Duplicate names are rejected regardless of whether their values are
equal. The canonicalization boundary rejects unsupported runtime objects such
as `Date` and class instances rather than allowing `toJSON` to transform them.

- `PolicyManagementService.createPolicyIdempotently` checks current
  `policy:create` permission inside the transaction, then prepares the
  validated command, reserves the key, writes policy/version/event, completes
  the reference, and returns only after commit. Replay verifies the stored
  historical HMAC key and digest, rechecks `policy:read`, and validates the
  referenced policy/version before returning a reference.
- `TenantPostgresRepository.createTenant` writes the tenant, initial owner
  membership, and tenant-created event in one transaction. It generates a
  tenant ID itself. No key, deduplication record, or replay contract exists.
- Migration `0008` is additive and uses the existing checksum-verified,
  transactional migration runner. Applied migration files are not edited.
- A database connection loss around `COMMIT` can leave the client unsure
  whether the transaction committed. Existing domain revisions do not resolve
  that uncertainty for generated-ID creation.
- Tenant creation remains subject to ADR-0005. No idempotency design enables
  self-service creation, authorizes tenant creation, provides an admission
  guard, or replaces membership authorization.

## 2. Approved key and request identity boundaries

Require exactly one `Idempotency-Key` header on each policy-create request.
The route inspects the actual raw header instances and rejects repeated,
array-valued, comma-combined, missing, empty, whitespace/newline, malformed,
or out-of-range values before using the validated key fingerprint. Format:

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

| Operation     | Uniqueness scope                                                                                 |
| ------------- | ------------------------------------------------------------------------------------------------ |
| Policy create | `policy.create.v1` + authenticated internal identity ID + authorized tenant ID + key fingerprint |
| Tenant create | Deferred; excluded from the product-owner-approved initial implementation scope                  |

Use operation-specific namespaces/tables so a policy key is scoped to the
authenticated identity and authorized tenant. A duplicate within that scope is
the same logical operation. Do not include an untrusted caller-supplied actor
or tenant membership claim. Any future tenant-create idempotency requires a
separate product-owner decision and ADR update.

Store a domain-separated SHA-256 fingerprint of the high-entropy key, not the
raw key. The request digest is a separate HMAC-SHA-256 over the canonical
request and uses a server-held, versioned digest key. This keyed digest avoids
making low-entropy or guessable request fields testable through an offline
dictionary against the database. All serving replicas must use the same
configured key ring. The ring may be absent for deployments not using the
route, but policy creation fails closed with sanitized `503` if it is absent.
Both configuration variables must be present together if configuring a ring.
Any operation that requires HMAC must obtain the ring through the fail-closed
typed accessor; absent current or referenced historical keys must never fall
back to another key or an unkeyed digest. Store the digest key
identifier, never the secret. Retain each old digest key while any corresponding
record remains, or require an approved migration strategy before retiring it.
Do not log request digests.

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

The API enforces an explicit 1 MiB transport limit of 1,048,576 UTF-8 bytes
through Fastify's `bodyLimit` setting and the raw JSON helper independently
checks the same limit before parsing or canonicalizing input. A future
oversized policy-create request returns `413`. Domain-valid policy data may
exceed this HTTP transport limit because the limit is an
HTTP transport envelope constraint and is separate from policy-domain limits. Do not
persist the submitted body.

### 2.1. Implemented key-ring behavior and rotation

HMAC configuration is runtime-only. It accepts a stable current key identifier
and a JSON key ring supplied through `HMAC_CURRENT_KEY_ID` and
`HMAC_KEYS_JSON`. Each secret is base64url-encoded and must provide at least
32 bytes. When a ring is configured, configuration rejects a missing or
unknown current key, duplicate or malformed identifiers, malformed base64url,
and insufficient key material. The ring may be absent when policy creation is
not used; the protected create route requires it and fails closed through the
typed unavailable outcome described above.

Generated SHA-256 HMAC digests use the canonical 43-character unpadded
Base64url encoding for exactly 32 bytes. Verification rejects padding,
whitespace, punctuation, noncanonical encodings, and any value that does not
decode and re-encode to the exact original text before constant-time
comparison. Malformed digest text is a mismatch; a syntactically valid
historical key ID absent from the configured ring remains unavailable.

Safe rotation procedure:

1. Introduce the new version to every serving instance.
2. Switch the current key identifier only after the new key is available on
   every serving instance.
3. Retain older keys while any records or replay guarantees reference them.
4. Retire a historical key only after an approved record-migration or retention
   procedure proves it is no longer needed.

## 3. Persistence architecture

### Approved initial architecture: operation-specific PostgreSQL records

For the approved policy-create-only scope, operation-specific PostgreSQL
records are used within the existing policy repository transaction. A future
tenant-create operation is excluded and is not authorized by this design.
Alternatives considered:

- **One shared idempotency table/repository:** shares indexes and replay code,
  but mixes a tenant-scoped policy operation with pre-tenant, identity-scoped
  tenant creation. It requires complex nullable/platform scope handling,
  distinct RLS policies, and different result foreign keys.
- **Operation-specific records:** the initial policy-create record is isolated
  from any future operation's data, transaction, authorization, and RLS
  boundary. Tenant-create idempotency is deferred.

The approved approach is an operation-specific policy table and repository
transaction methods. Do not create a standalone idempotency service or external
cache. The record must be written using the same database connection and
transaction as policy creation. Pure application helpers for canonicalization
and digest computation may be shared, but may not own or commit a separate
transaction.

Migration `0008_policy_create_idempotency.sql` adds the policy-create record
with:

- A tenant-scoped policy-create record keyed uniquely by tenant ID, verified
  internal identity ID, operation/version, and key fingerprint. Store the
  request digest/key ID, reservation/completion state, stable policy reference,
  and minimal timestamps. The implemented record references the tenant,
  verified identity, and completed policy version.
- Constraints ensuring only a complete successful result can commit. A
  reservation with no resource outcome exists only uncommitted inside the
  creating transaction; it must never be visible as a durable `pending`
  result.
- Forced RLS and explicit least-privilege grants. Policy records are scoped to
  both transaction-local tenant and verified identity settings. RLS is defense
  in depth: transaction-local settings are set by the
  application role and are not proof of identity. Application authorization
  remains mandatory.
- A uniqueness constraint for the exact policy scope above, plus only
  operational indexes justified by query and cleanup plans. Parameterize all
  database queries.

The PostgreSQL repository exposes transaction-scoped operations to attempt a
unique reservation, retrieve existing state, and record a completed stable
reference. Reservation insertion applies the configured finite PostgreSQL
`lock_timeout` only to that statement and restores it before policy writes.
These operations are integrated into the existing policy transaction; do not
expose a raw `PoolClient` to services or route handlers.

The key record should contain only the key fingerprint, keyed request digest
and key ID, trusted scope identifiers, stable resource reference, and minimal
timestamps. Do not store raw keys, full request bodies, tokens, authorization
claims, full HTTP response bodies, or policy definitions in idempotency
records.

## 4. Transaction and concurrency contract

For policy creation, the implemented transaction contract is:

1. Authenticate and derive the active internal identity from verified server
   context. Extract exactly one valid header without logging or persisting its
   raw value.
2. Begin the existing PostgreSQL transaction and authorize current
   `policy:create` permission against active identity, membership, and tenant
   rows.
3. Parse raw JSON with duplicate-name detection, validate the request schema,
   canonicalize the validated command, and compute the key fingerprint and
   HMAC digest before reservation.
4. Attempt a reservation. The unique constraint serializes identical scoped
   keys.
5. If new, create the policy, initial version, lifecycle event, and completed
   reference in the same transaction. If existing, verify its historical HMAC
   key and digest, reauthorize `policy:read`, and validate the referenced
   policy/version before returning a replay result.
6. Commit writes together. Any exception, conflict, or failed lifecycle event
   rolls back the resource, version, event, and idempotency outcome.

Task 06.4 implements this contract and its independent audit returned Accept
with Follow-up on 2026-12-11. A losing concurrent request does not generate or
disclose a candidate policy ID. A unique-index conflict is never treated as
success until the committed record, digest, and current authorization are
checked. Database uniqueness remains the correctness boundary across replicas.

An uncommitted reservation is invisible to other transactions. A concurrent
same-key request waits on the uniqueness conflict:

- If the first transaction commits, the second resolves the committed row and
  follows replay or key-mismatch behavior.
- If the first transaction rolls back, the waiting request may reserve the
  key and become the first creator.
- The route requires `IDEMPOTENCY_RESERVATION_WAIT_MS`, a positive integer no
  greater than PostgreSQL's millisecond integer range. There is no default;
  absent configuration makes policy creation return sanitized `503`, and
  malformed configured values fail configuration. The numerical value remains
  unselected pending load testing. The repository applies the configured
  `lock_timeout` only to the unique reservation statement. A lock timeout from
  that exact statement maps to `409 IDEMPOTENCY_REQUEST_IN_PROGRESS`; timeout,
  deadlock, serialization, connection, and other failures elsewhere map to
  sanitized `503`. No transaction retries are performed.

The existing repositories already commit resource and corresponding lifecycle
event atomically. Idempotency outcome must join—not replace—that guarantee.
A completed idempotency record without its resource/event, or a resource/event
without its record, must be impossible after commit. This atomic create contract
and the bounded concurrent wait are implemented and await independent review.

## 5. Replay and error contract

Do not store or promise the original HTTP response snapshot. Store a stable
resource reference and return the following behavior:

| Case                                                        | Proposed response                                                                                                                                                                                                                                                                   |
| ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. First successful request                                 | `201 Created`, normal policy-create response body, and `Location`. The policy, initial version, lifecycle event, and idempotency outcome commit atomically.                                                                                                                         |
| B. Repeated key and same canonical request                  | `200 OK`, `Idempotency-Replayed: true`, and a minimal stable policy/version reference only. Do not repeat the original policy definition. The caller follows the reference with an ordinary authorized `GET`, which returns current state, not the original creation-time snapshot. |
| C. Same scoped key, different canonical request             | `409 IDEMPOTENCY_KEY_REUSED`, generic envelope, no resource identifier or stored body. Do not mutate state.                                                                                                                                                                         |
| D. Same key while first request is executing                | Wait on the unique reservation up to the approved lock wait. If it commits, return case B or C. If it rolls back, this request may become case A. If the wait expires, return `409 IDEMPOTENCY_REQUEST_IN_PROGRESS` with no resource details.                                       |
| E. Client retries after commit but acknowledgement was lost | The committed resource and outcome are both present. After fresh authentication and authorization, same key/body returns case B; a changed body returns case C. If the database is unavailable, fail closed with `503` and resolve only after availability returns.                 |
| F. Retry after failed/rolled-back transaction               | No durable key outcome, resource, or successful event remains. A retry may become a new first request and return case A, or receive the current validation/authorization failure. Deterministic errors are not cached as successful outcomes.                                       |

Policy replay must revalidate the current authenticated internal identity,
active tenant membership, and current `policy:create` permission inside the
same transaction. Before returning a resource reference, also require current
`policy:read` authorization for that resource; if no longer visible or
cross-tenant, use the normal non-enumerating `404` behavior. Do not broaden
the existing role/permission matrix.

Tenant-create replay is out of scope and is not authorized by this ADR's
initial implementation.

Malformed key or request: `400`. Authentication and policy authorization use
the current policy API contract. Key mismatch and bounded in-progress wait:
`409`. Digest configuration,
authentication/authorization dependency, or PostgreSQL unavailability:
generic `503`, no fallback to unprotected creation. Never return internal SQL,
keys, digests, stored policy content, or whether another principal owns a
matching key.

## 6. Retention and cleanup

The product owner approved the v1 architecture boundary that a compact
successful outcome remains associated with the resource lifetime, with no
automatic cleanup in v1. Detailed retention operations, monitoring, backup,
key rotation and capacity still require specialist review.

Alternatives:

1. **Finite replay retention:** reduces storage but ends the duplicate
   prevention guarantee after expiry. Reusing an expired key could create a
   second resource unless a tombstone remains. Clients must know the expiry
   contract and must never intentionally recycle keys.
2. **Permanent compact outcome/tombstone:** preserves same-key duplicate
   prevention and stable replay for the resource lifetime, but storage grows
   with successful creates and old digest-key material may need to remain
   available.

Retain only the minimal successful outcome for the lifetime of the created
policy resource, with no automatic deletion in v1. This avoids a hidden expiry
window and makes uncertain-commit retries reliable. No automatic cleanup is
approved for the initial implementation. Any finite retention or cleanup
requires an explicit ADR/product-owner change, documented guarantee expiry,
and specialist review. Cleanup must never delete a live or uncommitted
reservation or silently allow reuse during an approved active period.

Measure record count, growth rate, lock wait/timeout, conflict rate, replay
rate, and digest-key age without logging keys, digests, request bodies, or
resource content. Alert thresholds and retention-related operational
procedures require owner approval. Do not use a general platform-wide
rate-limiting system for this feature.

## 7. Migration, rollout, and backfill

- Additive migration `0008_policy_create_idempotency.sql` is implemented;
  it adds only policy-create persistence. It is transactional and covered by
  the existing checksum/advisory-lock migration runner. Never edit applied
  migration history.
- The new table has no historical request keys to backfill: previous policy
  creation requests did not carry them. Existing resources remain valid but
  cannot be retroactively associated with a client key.
- Roll out schema before code that requires it. The policy-create route uses
  the transaction methods and fails closed on missing schema, digest
  configuration, reservation-wait configuration, or required transaction
  methods.
- Tenant creation remains hard-disabled under ADR-0005. Tenant-create
  idempotency is deferred and does not authorize self-service.

## 8. Required verification

Task 06.3's persistence tests ran against an isolated PostgreSQL 17
database: 27 integration tests passed, including fresh migration, upgrade,
checksum/repeat, rollback, restricted-role grants, RLS isolation, constraints,
and persistence lifecycle/data-minimization checks. The independent audit
disposition is Accept with Follow-up.

Task 06.4's final implementation-run PostgreSQL 17.12 integration suite passed
35 tests with zero skipped. It includes first create and reference-only replay,
canonical property-order equivalence, same-key/different-request conflict,
concurrent identical and different-body requests, a PostgreSQL-generated
reservation lock timeout, a waiter creating after the winner rolls back,
trigger-injected failures at the policy/version/event/outcome write stages,
database-generated active-connection termination with rollback,
current-authorization changes, missing historical HMAC key, and stale-
reference denial. The implementation-run full suite passed 161 tests with zero
skipped across 16 files. The independent reviewer separately reran 71
non-database tests across five files. Route tests cover actual raw header
instances, duplicate/escaped/nested JSON properties, malformed JSON, body
limits, caller-controlled identity/tenant fields, UTF-8 rejection, and log
redaction.

Synthetic SQLSTATE checks prove only that injected `40001`, `40P01`, `55P03`,
and `57014` errors outside the reservation operation map to sanitized
unavailability. They are not evidence of engine-generated serialization or
deadlock failures. The separate LOW follow-up remains to revalidate the
internal `ProcessInterrupts` diagnostic across PostgreSQL 17 minor versions
and future image upgrades. Task 06.5 final integration evidence is complete
with a recommendation of ACCEPT WITH FOLLOW-UP. Tenant-create tests are
excluded from this approved scope.

The remaining end-to-end policy-create verification must cover:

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
- Current membership/permission and identity status are rechecked on replay.
  Revoked, suspended, inactive, cross-tenant, and unauthorized callers cannot
  retrieve stored resource references.
- RLS, unique constraints, key scope separation across principal/tenant,
  operation/version constraints, digest-key rotation behavior, lock timeout classification, and
  database unavailability all fail closed.
- Logs and errors contain no raw key, request body, digest, token, or sensitive
  resource content.

## 9. Remaining detailed decisions, reviews, and acceptance

The product-owner-approved architecture and operation scope are recorded in
ADR-0006 on 2026-12-05. The following detailed approvals, operational decisions,
and implementation evidence remain outstanding:

- **Product/API owner:** confirm client compatibility and retry expectations
  before route integration. No tenant-create idempotency or tenant creation
  activation is approved.
- **Security/operations:** secret custody source, key generation, rotation,
  recovery, historical-key retention operations, telemetry redaction, and
  retained metadata review.
- **Database/platform:** exact application-role grants and role attributes,
  migration review, capacity/monitoring thresholds, backups, and recovery.
  Task 06.3 integration tests exercise the proposed restricted role; this is
  not specialist approval of production grants.
- **Load testing:** choose the configurable bounded reservation wait from
  measured behavior. The exact numerical timeout remains unapproved; two
  seconds is not a fixed approved value.
- **Task 06.3 Accept with Follow-up:** add direct assertions for exact named
  constraint mappings; a dedicated statement-timeout regression; engine-
  generated serialization/deadlock verification where a deterministic fixture
  is feasible; production database role/grant/inheritance review; HMAC secret
  custody and rotation; historical key retention; backup and recovery;
  monitoring and capacity; and load-tested reservation-wait configuration.
- **Task 06.2:** independent final audit returned ACCEPTED WITH FOLLOW-UP.
  The independent rerun passed 57 focused helper/API tests across
  `idempotency.test.ts`, `hmac-key-ring.test.ts`, `request-json.test.ts`, and
  `app.test.ts`. Route-level integration findings are resolved. Earlier
  PostgreSQL 17.12 Task 06.5 evidence remains 37 integration tests and 165
  full-suite tests passed, zero skipped, but was not rerun in this independent
  review because database credentials and variables were unavailable.
- **Task 06.4:** independent audit returned Accept with Follow-up on
  2026-12-11; preserve the LOW `ProcessInterrupts` compatibility follow-up.
  Task 06.5 final integration evidence is complete with a recommendation of
  ACCEPT WITH FOLLOW-UP. No Phase 1 completion or production-readiness claim
  follows from Task 06.4.

Phase 1 remains IN PROGRESS; no runtime enforcement or tenant self-service is
enabled by this work.

## References

- [ADR-0002 — Separate policy lifecycle management from evaluation](decisions/ADR-0002-policy-management-boundary.md)
- [ADR-0003 — PostgreSQL for durable policy lifecycle persistence](decisions/ADR-0003-postgresql-policy-persistence.md)
- [ADR-0004 — External JWT identity and database-backed tenant authorization](decisions/ADR-0004-identity-and-authorization.md)
- [ADR-0005 — Fail-closed admission for self-service tenant creation](decisions/ADR-0005-tenant-creation-admission-guard.md)
- [ADR-0006 — Durable API idempotency records](decisions/ADR-0006-durable-api-idempotency.md)
- [Protected policy API v1](policy-api-v1.md)
- [Phase 1 execution and acceptance plan](../roadmap/phase-1-security-core-plan.md)
