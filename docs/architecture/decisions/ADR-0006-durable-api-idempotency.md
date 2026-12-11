# ADR-0006: Durable idempotency for generated-ID API creation

- **Status:** Accepted — initial policy-create-only architecture; Task 06.2
  independent final audit disposition is ACCEPTED WITH FOLLOW-UP; Task 06.3
  independent audit disposition is Accept with Follow-up; Task 06.4
  independent audit disposition is Accept with Follow-up (2026-12-11), with
  its LOW PostgreSQL 17 diagnostic-compatibility follow-up retained; Task 06.5
  final integration evidence is complete with a recommendation of ACCEPT WITH
  FOLLOW-UP; operational sign-offs remain pending
- **Date:** 2026-11-30
- **Product-owner approval:** 2026-12-05 (initial operation scope and
  architecture boundaries below)

## Context

The Phase 1.6 policy API includes policy creation with server-generated IDs.
The protected policy-create route is implemented with durable idempotency;
other mutation routes remain unimplemented.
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

## Accepted product-owner decisions and approved initial scope

The product owner approved the following decisions on 2026-12-05:

1. The initial operation scope is policy creation only. Tenant-create
   idempotency is deferred and excluded from this implementation. This ADR
   does not authorize policy mutation route integration by itself or enable
   tenant self-service.
2. Use validated canonical request content and versioned HMAC-SHA-256.
   Missing current or historical HMAC keys fail closed; no key fallback or
   unkeyed digest is allowed.
3. Replay requires fresh authentication and current authorization; an
   idempotency key is never authentication or authorization.
4. Same-scope requests are serialized using PostgreSQL uniqueness and
   transaction boundaries. In-progress handling uses bounded waiting and an
   explicit in-progress conflict response. The wait must be configurable and
   bounded; no numerical timeout has been approved. The two-second value
   mentioned as a candidate in the decision packet is not an approved fixed
   value and must not be implemented as such.
5. Implement persistence using operation-specific PostgreSQL records, RLS,
   and least-privilege access, within the existing policy repository
   transaction. Never persist raw idempotency keys, request bodies, or
   cryptographic secrets.
6. Preserve atomicity: policy resource, initial version, lifecycle event,
   and successful idempotency outcome commit together or none commit.
7. Retain the documented proposed defaults for retention, reference-only
   replay, historical-key retention, schema constraints, and monitoring.
   Those defaults remain recommendations; their detailed implementation and
   operational sign-offs remain outstanding.
8. Use an additive forward migration after the current migration sequence;
   never modify applied migration history. Existing resources have no
   historical idempotency keys and cannot be backfilled.

## Recommended defaults retained for review

These are not separately approved operating policies:

- Retain the minimal successful outcome/tombstone for the lifetime of the
  resource, with no automatic cleanup in the first implementation.
- Return reference-only replay after current authorization, and require an
  ordinary authorized GET for current resource state.
- Retain historical HMAC keys as long as any retained record requires them.
- Use operation-specific schema constraints, RLS and least privilege; exact
  database role grants require database/platform review.
- Use low-cardinality monitoring without raw keys, fingerprints, digests,
  request bodies or resource content.

The detailed proposed contracts, transaction behavior, replay authorization,
logical record fields, operational alternatives, and verification plan are in
[Durable API idempotency v1](../idempotency-v1.md).

## Task 06.3 persistence implementation evidence and audit disposition

Task 06.3 implementation is reported complete; its independent audit
disposition is **Accept with Follow-up**. Additive
migration `0008_policy_create_idempotency.sql` adds the policy-create-only
record with tenant/verified-identity scope, operation/version, unique key
fingerprint, canonical request digest and HMAC key identifier,
reservation/completion state, stable policy-version reference, and minimal
timestamps. The migration enforces uniqueness, integrity/state constraints,
forced RLS, and transaction-context scope. The PostgreSQL repository exposes
reservation lookup, unique reservation, existing-state retrieval, and
completion operations on its existing transaction.

The migration and repository were tested against isolated PostgreSQL 17;
`pnpm test:integration` passed 27 tests, including fresh migration,
upgrade/checksum/repeat behavior, rollback, restricted-role grants, RLS
isolation, constraints, and persistence/data-minimization checks. The test role
is disposable test infrastructure, not approval of exact production grants.
The audit follow-ups remain: direct assertions for exact named constraint
mappings; a dedicated statement-timeout regression; engine-generated
serialization/deadlock verification where a deterministic fixture is feasible;
production database role/grant/inheritance review; HMAC secret custody and
rotation; historical key retention; backup and recovery; monitoring and
capacity; and load-tested reservation-wait configuration.

## Task 06.4 implementation evidence

The policy-create HTTP route uses the strict raw JSON parser, duplicate-key
detection, canonicalization, key fingerprinting, and HMAC key ring. Current
authorization, reservation, policy/version/event creation, outcome completion,
and commit share one repository transaction. Replay checks the historical key,
digest, current create/read authorization, and stored resource reference. The
final Task 06.4 implementation-run validation passed on PostgreSQL 17.12:
four diagnostic tests, 35 PostgreSQL integration tests with zero skipped, and
161 full-suite tests with zero skipped across 16 files. Formatting, lint,
typecheck, build, and diff checks passed. The independent reviewer separately
reran 71 non-database tests across five files; these results are distinct from
the implementation-run PostgreSQL evidence. The audit returned Accept with
Follow-up on 2026-12-11; revalidation of the internal `ProcessInterrupts`
diagnostic across PostgreSQL 17 minor versions and future image upgrades
remains LOW follow-up. Synthetic SQLSTATE checks are not claimed as
engine-generated deadlocks or serialization failures.

## Consequences

- Policy authorization and policy lifecycle/event writes remain inside the
  existing `PolicyRepository.transact` boundary. The PostgreSQL transaction
  now exposes narrow reservation lookup/insert/completion operations. Task
  06.3 does not integrate an HTTP mutation route or complete the atomic
  policy-create flow.
- Tenant-create idempotency is excluded from the approved initial scope.
- The initial policy-create record is tenant-scoped and uses the existing
  policy repository transaction. A separate tenant-create record/table is
  deferred; no tenant-create operation may be integrated under this scope.
- Failed or denied transactions leave no successful key outcome and may be
  retried.
- Replays reveal only a stable reference and only after current authorization.
  They do not prove identity or preserve access after membership revocation.
- Exact retention/expiry policy, numerical lock-wait timeout, secret custody
  and rotation operations, restricted database role grants, backup/recovery,
  capacity and alert thresholds, and detailed monitoring sign-offs remain
  unresolved. Security/operations review is required for secret custody,
  rotation and backup; database/platform review is required for exact role
  grants.
- The policy-create route has durable idempotency implementation evidence and
  its independent audit returned Accept with Follow-up. Tenant-create
  idempotency is deferred and the tenant creation route remains hard-disabled
  under ADR-0005.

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

## Remaining detailed implementation and operational sign-offs

See the [Phase 1 blocker decision packet](../../roadmap/phase-1-blocker-decision-packet.md)
for the approved decisions, unresolved details, alternatives, failure
behavior, tests, and acceptance criteria. Product approval of the architecture
does not replace these specialist reviews or implementation evidence.

- Product/API: client compatibility with the approved policy-create-only
  scope and proposed reference-only replay; confirm retry expectations and
  whether finite retention is ever acceptable. Current proposed retention
  remains lifetime-of-resource with no initial cleanup.
- Security/operations: secret custody source, key generation, rotation,
  recovery, historical-key retention implementation, telemetry redaction and
  acceptable retained metadata.
- Database/platform: exact restricted app-role grants and role attributes,
  table constraints, RLS policies, migration review, lock-timeout
  configuration mechanism, monitoring/capacity thresholds, backups and
  recovery procedures.
- Load testing: select the configurable bounded lock-wait value from
  measured behavior. Two seconds is only a candidate, not an approved value.
- Tenant provisioning: tenant-create idempotency is explicitly deferred from
  this initial scope. Any future inclusion requires a separate product-owner
  decision and ADR update after ADR-0005 admission controls are approved.
- Implementation/audit: Task 06.2 is ACCEPTED WITH FOLLOW-UP following 57
  passing focused helper/API tests across four test files. Earlier PostgreSQL
  17.12 Task 06.5 evidence remains 37 integration tests and 165 full-suite
  tests passed, but was not rerun during this independent review because
  database credentials and variables were unavailable. Task 06.3 and Task 06.4
  are Accept with Follow-up.
  Task 06.5 final integration evidence is complete with a recommendation of
  ACCEPT WITH FOLLOW-UP.

## References

- [ADR-0002 — Separate policy lifecycle management from evaluation](ADR-0002-policy-management-boundary.md)
- [ADR-0003 — PostgreSQL for durable policy lifecycle persistence](ADR-0003-postgresql-policy-persistence.md)
- [ADR-0004 — External JWT identity and database-backed tenant authorization](ADR-0004-identity-and-authorization.md)
- [ADR-0005 — Fail-closed admission for self-service tenant creation](ADR-0005-tenant-creation-admission-guard.md)
- [Durable API idempotency v1](../idempotency-v1.md)
