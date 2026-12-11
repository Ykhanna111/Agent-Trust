# Protected policy API v1 — proposed contract

- **Status:** Design specification; tenant policy collection listing,
  policy-summary detail, policy-version history and detail, and lifecycle-event
  history reads implemented; policy creation implemented with durable
  idempotency; other policy mutation routes remain unimplemented.
- **Date:** 2026-11-30
- **Roadmap:** Phase 1.6 — Protected Policy API & Tenant Provisioning Guardrails.

This specification connects the existing policy lifecycle domain to the
authenticated Fastify API. The tenant-scoped policy-summary service and
repository queries, `GET /v1/tenants/:tenantId/policies` collection-read route,
and `GET /v1/tenants/:tenantId/policies/:policyId` summary-detail route are
implemented and covered by API tests and restricted-role PostgreSQL
integration tests. The paginated version-history route and single-version read
route are also implemented and covered by API tests and restricted-role
PostgreSQL integration tests. The bounded lifecycle-event history route is
implemented and covered by API tests and restricted-role PostgreSQL integration
tests. policy creation with durable idempotency is implemented; other policy
mutation routes and tenant-creation admission control remain unimplemented.
Phase 1.6 and Phase 1 remain IN PROGRESS; Phase 1.7 is IN PROGRESS with
acceptance blocked.
The [Phase 1 plan](../roadmap/phase-1-security-core-plan.md) and
[phase tracker](../roadmap/phase-tracker.md) remain authoritative for status
and acceptance.

The tenant-creation endpoint now authenticates requests and returns
`403 TENANT_CREATION_DISABLED`; no configuration enables it. This hard-disabled
route is an interim fail-closed boundary, not the admission guard proposed
below. No admission authorizer or durable quota exists. Public self-service
remains blocked until an approved guard is implemented and verified.

## 1. Existing implementation to reuse

### Policy domain and persistence

- `@agenttrust/policy-engine` provides strict `PolicyDefinitionSchema`,
  `PolicyRuleSchema`, and deterministic evaluation. Definitions require
  unique rule IDs; `ALLOW` rules must constrain agent IDs, tool names, and
  operations. Rules are limited to 1,000 per definition; selector arrays are
  limited to 256 values; labels are limited to 256 characters.
- `PolicyManagementService` in
  [`packages/policy-management/src/service.ts`](../../packages/policy-management/src/service.ts)
  already implements `createPolicy`, `updateDraft`, `createVersion`,
  `validateDraftForPublication`, `publish`, `disable`, `rollback`,
  `getVersion`, `listVersions`, paginated `listVersionPage`, tenant-scoped `getPolicySummary` and
  `listPolicySummaries`,
  `listEvents`, and
  `getActivePolicyForEvaluation`.
- `PolicyActionInputSchema`, `PolicyVersionRecordSchema`,
  `PolicyLifecycleEventSchema`, and `PolicyLifecycleReasonSchema` define
  strict domain shapes. The API must validate request bodies independently
  and pass only the corresponding domain input to the service.
- `PolicyRepository.transact` and `PolicyRepositoryTransaction` provide
  transactional authorization, version, revision, and event operations.
  `createPolicyPostgresRepository` already implements the production
  PostgreSQL adapter; it uses tenant-scoped queries, forced RLS, aggregate
  locking, and atomic state/event transactions.
- The repository transaction already supports `getAggregateRevision`,
  `getVersion`, `listVersions`, bounded `listVersionPage`,
  bounded `listEventPage`, `getActiveVersion`, `listEvents`, and
  tenant-scoped `getPolicySummary` and `listPolicySummaries`. The public
  `PolicyPostgresRepository` only adds `close()` to the transaction interface.

The `PolicySummary` and `PolicySummaryPage` contracts,
`getPolicySummary`, and `listPolicySummaries` are implemented in the
policy-management package and PostgreSQL transaction adapter. Version-history
pagination uses the implemented `PolicyVersionPage` contract and
`listVersionPage`; it fetches at most `limit + 1` rows using the
`(tenant_id, policy_id, version_number)` primary key and exclusive ascending
version-number comparison. `getVersion` returns one validated version record.
Each service read authorizes and queries inside one
`PolicyRepository.transact` callback. Unit tests and real PostgreSQL
integration tests using the restricted application role verify read
permissions, tenant isolation, summary/version fields, pagination, status
denials, and transaction-local RLS context cleanup. The collection,
summary-detail, version-history, single-version, and lifecycle-event history
API routes are implemented. Event history uses the bounded page operation;
the legacy unbounded `listEvents` method is not exposed:

```text
type PolicySummary = {
  tenantId: string;
  policyId: string;
  aggregateRevision: number;
  latestVersionNumber: number;
  activeVersionNumber: number | null;
};

type EventCursor = {
  timestamp: string;
  eventId: string;
};

type PolicySummaryPage = {
  items: PolicySummary[];
  nextAfterPolicyId: string | null;
};

type PolicyVersionPage = {
  items: PolicyVersionRecord[];
  nextAfterVersionNumber: number | null;
};

type PolicyEventPage = {
  items: PolicyLifecycleEvent[];
  nextCursor: EventCursor | null;
};

getPolicySummary(
  tenantId: string,
  policyId: string,
): Promise<PolicySummary | undefined>

listPolicySummaries(
  tenantId: string,
  afterPolicyId: string | undefined,
  limit: number,
): Promise<PolicySummaryPage>

listVersionPage(
  tenantId: string,
  policyId: string,
  afterVersionNumber: number | undefined,
  limit: number,
): Promise<PolicyVersionPage>

listEventPage(
  tenantId: string,
  policyId: string,
  afterTimestamp: string | undefined,
  afterEventId: string | undefined,
  limit: number,
): Promise<PolicyEventPage>
```

`PolicySummary` contains `tenantId`, `policyId`, `aggregateRevision`,
`latestVersionNumber`, and nullable `activeVersionNumber`. `EventCursor`
contains the exact event timestamp and event ID returned by a page. Page
results contain bounded items and the matching next cursor.
`getPolicySummary` and `listPolicySummaries` must query only the requested
tenant; the version and event page operations must query only the requested
tenant and policy. The implemented list query sets transaction-local tenant
RLS context, explicitly filters by `tenant_id`, and uses the existing
`(tenant_id, policy_id)` primary key for ascending exclusive keyset pages. It
fetches at most `limit + 1` summary rows; it does not load policy definitions
or perform unbounded API-layer sorting or slicing. Its lateral lookups use the
`(tenant_id, policy_id, version_number)` primary key for the latest version
and the partial active-version index for active state.

The API page projections are:

```text
type PolicySummaryListResponse = {
  tenantId: string;
  items: PolicySummary[];
  nextAfterPolicyId: string | null;
};

type PolicyVersionListResponse = {
  tenantId: string;
  policyId: string;
  items: PolicyVersionRecord[];
  nextAfterVersionNumber: number | null;
};

type PolicyEventListResponse = {
  tenantId: string;
  policyId: string;
  items: PolicyLifecycleEvent[];
  nextCursor: EventCursor | null;
};
```

The service/repository page types do not have to repeat the root path
identifiers; route handlers add them from the trusted tenant context and
validated path parameters. Version records and lifecycle events retain their
existing domain fields and timestamp/revision metadata.
Existing primary-key/index order supports policy-ID and version-number
keysets; the event index supports the timestamp/event-ID keyset. Restricted
application-role PostgreSQL integration tests verify tenant isolation for the
implemented summary, version, and lifecycle-event read operations, including
foreign-tenant event non-disclosure and restricted-role RLS. Query-plan
measurements at production-scale cardinalities remain unverified. Each service method must call authorization
and its transaction repository operation from one `PolicyRepository.transact`
callback. Repository methods receive tenant and policy IDs explicitly, set
transaction-local tenant scope, and must not expose a database client or
perform authorization in a separate transaction. The repository receives
`limit` only after service/API validation (1–100) and fetches at most
`limit + 1`; it returns at most `limit` items and a cursor only when the extra
row proves another page exists. Separate page requests may observe mutations
between requests; pagination is not a consistent multi-request snapshot.

The service additions are:

```text
getPolicySummary(actor, policyId) -> PolicySummary
listPolicySummaries(actor, afterPolicyId?, limit) -> PolicySummaryPage
listVersionPage(actor, policyId, afterVersionNumber?, limit) -> PolicyVersionPage
listEventPage(actor, policyId, afterCursor?, limit) -> PolicyEventPage
```

`listPolicySummaries` is implemented in `PolicyManagementService` with a
default page size of 50, strict cursor and 1–100 size validation, current
`policy:read` authorization without a fabricated policy ID, and validation of
the typed tenant-scoped result. `getPolicySummary`, `listVersionPage`, and
`listEventPage` are also implemented with transaction-bound authorization and
tenant-scoped repository operations. The corresponding collection, detail,
version, and lifecycle-event read routes are implemented; policy mutation
routes remain unimplemented.

The existing mutation methods return only `PolicyVersionRecord`. To provide
the committed aggregate revision without a post-commit race, add and return
this proposed service result from `createPolicy`, `updateDraft`,
`createVersion`, `publish`, `disable`, and `rollback`:

```text
type PolicyMutationResult = {
  version: PolicyVersionRecord;
  aggregateRevision: number;
}
```

Construct it inside the same repository transaction after the mutation's
revision check/increment. The API wraps that result in the
`PolicyMutationResponse` projection defined above. Do not separately read the
aggregate after commit.

### Identity and permission model

- Authenticate through the existing `IdentityAuthenticator` and construct
  `PolicyActorContext` with `createPolicyActorContext(principal, tenantId)`.
  The actor ID must be the verified internal identity ID; actor, role,
  permission, and tenant-membership claims in request bodies or JWT claims
  are not authority.
- `MembershipPolicyAuthorization` and the transaction's
  `getActiveMembershipForAuthorization` lookup are the authorization path.
  Authorization must occur inside the same repository transaction as the
  requested policy operation, against the currently active identity,
  membership, and tenant rows.
- The tenant ID in the path is an untrusted scope selector, not proof of
  membership. Do not rely on the principal's cached membership representation
  as the authorization decision.
- Preserve the existing policy permissions exactly:

  | Tenant role    | `policy:create` | `policy:read` | `policy:edit` | `policy:publish` | `policy:disable` | `policy:rollback` |
  | -------------- | --------------: | ------------: | ------------: | ---------------: | ---------------: | ----------------: |
  | owner          |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
  | admin          |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
  | policy_manager |             Yes |           Yes |           Yes |              Yes |              Yes |               Yes |
  | developer      |             Yes |           Yes |           Yes |               No |               No |                No |
  | auditor        |              No |           Yes |            No |               No |               No |                No |
  | viewer         |              No |           Yes |            No |               No |               No |                No |

No route grants additional permissions or treats an evaluation result as
authority to execute an action.

## 2. Route and response conventions

All policy routes require a verified bearer access token and use this base:

```text
/v1/tenants/{tenantId}/policies
```

`tenantId` and `actorId` use the existing actor identifier bounds;
`policyId` and version path parameters use the existing
`PolicyTargetSchema` bounds where applicable: identifiers are 1–128
characters matching `^[A-Za-z0-9][A-Za-z0-9._:-]*$`. Version numbers and
revisions are positive integers no greater than 2,147,483,647.

Requests require `Content-Type: application/json`; unsupported media types
return `415 UNSUPPORTED_MEDIA_TYPE`. Request objects are strict: unknown
properties are rejected. The Fastify API enforces a 1 MiB request-body limit,
and policy creation independently checks the raw UTF-8 bytes before parsing;
oversized requests return `413`. Do not log request bodies, policy
definitions, bearer tokens, or submitted secrets.

Successful responses are JSON. Lifecycle records and events use the existing
domain schema shapes. Mutation responses use the proposed
`PolicyMutationResponse` envelope below.

`PolicyMutationResponse` is a proposed API projection, not an existing domain
type:

```text
type PolicyMutationResponse = {
  tenantId: string;
  policyId: string;
  versionNumber: number;
  version: PolicyVersionRecord;
  aggregateRevision: number;
}
```

The server derives the top-level tenant ID from the trusted actor context and
the policy/version IDs from the returned record; the caller cannot override
them.

```json
{
  "tenantId": "tenant-123",
  "policyId": "policy-456",
  "versionNumber": 2,
  "version": {
    "definition": {
      "tenantId": "tenant-123",
      "policyId": "policy-456",
      "policyVersion": "2"
    },
    "lifecycle": {
      "state": "draft",
      "versionNumber": 2,
      "revision": 1,
      "createdBy": "identity-789",
      "lastModifiedBy": "identity-789",
      "createdAt": "2026-11-30T12:00:00.000Z",
      "lastModifiedAt": "2026-11-30T12:00:00.000Z",
      "derivedFromVersion": 1
    }
  },
  "aggregateRevision": 2
}
```

The `version` property is the existing `PolicyVersionRecord` shape;
`tenantId`, `policyId`, `versionNumber`, and `aggregateRevision` are explicit
API projection fields. The service currently returns only a
`PolicyVersionRecord` for mutations; returning aggregate revision requires
new service/repository support or a service result that atomically includes
the revision. Do not query the revision after commit in a separate transaction
and claim it belongs to the mutation.

For successful mutations, the expected aggregate revision is checked and
incremented exactly once by the transactional operation (`1` for creation,
otherwise `expectedAggregateRevision + 1`). Return that committed revision.
A client must use it and the version lifecycle revision for its next
conditional mutation; it must not infer successful state from a timed-out
request.

Error responses use the existing generic envelope:

```json
{
  "error": {
    "code": "POLICY_CONFLICT",
    "message": "Policy state changed; reload and retry the operation."
  }
}
```

| HTTP status | Proposed condition and response behavior                                                                                                                                                                                                                                                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `400`       | Malformed path/query/body or strict-schema failure: `INVALID_REQUEST`; missing or malformed required `Idempotency-Key`: `INVALID_IDEMPOTENCY_KEY`; do not echo invalid values.                                                                                                                                                                                     |
| `401`       | Missing or malformed credentials, cryptographically invalid/expired token, or inactive internal identity: `UNAUTHENTICATED`. Do not distinguish token failure reasons in the response.                                                                                                                                                                             |
| `403`       | Authenticated active tenant member lacks the operation permission: `POLICY_PERMISSION_DENIED`. Return this for the same denied operation regardless of whether an object identifier happens to exist. Requires the authorization layer to distinguish permission denial from absent/inactive membership.                                                           |
| `404`       | Tenant membership absent, suspended, revoked, or tenant inactive; missing policy/version; or cross-tenant resource access: generic `RESOURCE_NOT_FOUND`. Do not distinguish these cases or reveal foreign-object existence.                                                                                                                                        |
| `409`       | Stale version/aggregate revision or repository concurrency conflict: `POLICY_CONFLICT`; invalid lifecycle transition: `INVALID_POLICY_TRANSITION`; idempotency key reused for a different request: `IDEMPOTENCY_KEY_REUSED`; bounded same-key reservation wait: `IDEMPOTENCY_REQUEST_IN_PROGRESS` as specified in [Durable API idempotency v1](idempotency-v1.md). |
| `413`       | Request exceeds the explicit body limit: `REQUEST_TOO_LARGE`.                                                                                                                                                                                                                                                                                                      |
| `415`       | Unsupported request content type: `UNSUPPORTED_MEDIA_TYPE`.                                                                                                                                                                                                                                                                                                        |
| `422`       | Structurally valid request whose policy definition fails domain validation: `INVALID_POLICY`.                                                                                                                                                                                                                                                                      |
| `503`       | Identity verifier/identity repository, authorization, or policy persistence dependency unavailable: `AUTHENTICATION_UNAVAILABLE` or generic `SERVICE_UNAVAILABLE`; never fail open. If commit acknowledgement is lost, the mutation outcome may be unknown.                                                                                                        |
| `500`       | Corrupt stored record or unexpected internal failure: generic `INTERNAL_ERROR`; log only safe request/error metadata.                                                                                                                                                                                                                                              |
| `429`       | Proposed tenant-creation admission budget exhausted: `TENANT_CREATION_LIMIT_REACHED`; not used by current code.                                                                                                                                                                                                                                                    |

All errors use `{ "error": { "code": "...", "message": "..." } }` with stable
generic messages. `401` does not disclose whether a token was expired or
cryptographically invalid. A valid identity with no active membership in the
selected tenant receives `404`; an active member lacking a required policy
permission receives `403`, uniformly for that operation so the target's
existence is not disclosed. A member permitted to read the resource receives
`404` for a missing or cross-tenant object.

Today, `MembershipPolicyAuthorization` and `PolicyManagementService` collapse
missing/inactive membership and insufficient role permission into
`AUTHORIZATION_DENIED`; the latter returns no reason. The existing
`PolicyManagementError` also has only the generic `AUTHORIZATION_DENIED` code.
The status distinction above is a proposed contract requiring a typed
authorization-denial reason preserved by the service (or equivalent
transaction-scoped membership/permission result). It is not behavior the
current interfaces can provide. The proposed distinction is:

```text
PolicyAuthorizationDenied.reason:
  | "TENANT_MEMBERSHIP_REQUIRED"  // absent, suspended, revoked, inactive tenant, or invalid stored role
  | "PERMISSION_DENIED"           // active recognized tenant role lacks requested permission
```

`PolicyManagementService` must preserve this reason in a typed management
error rather than flattening both outcomes to `AUTHORIZATION_DENIED`.
`AUTHORIZATION_UNAVAILABLE` remains distinct and maps to `503`.

No policy lifecycle event should be fabricated for a denied tenant-wide list:
the existing event schema requires a policy and version target. The
limitation on tenant-level audit evidence is explicit; it is not evidence of
comprehensive audit coverage.

Authentication configuration has a separate boundary: if no authenticator,
required provider configuration, or identity repository is available, return
`503 AUTHENTICATION_UNAVAILABLE` before credential validation, matching the
existing API's current behavior. When authentication is configured, missing,
malformed credentials, rejected signatures/claims, or expired tokens map to
`401 UNAUTHENTICATED`; verifier/JWKS or identity-repository outages map to
`503`. The current authenticator maps an inactive internal identity to
`AuthenticationRejected`, so it also maps to `401`. A new verified identity
may be provisioned internally by the existing identity resolver, but having
no active membership in a tenant still yields the non-enumerating `404`.
Thus, absent credentials map to `401` only when authentication is configured;
when the authenticator itself is unavailable, the configured service state
maps to `503` regardless of whether a credential was supplied.

For tenant creation, the proposed enabled-state authorizer and admission
responses are distinct from policy RBAC:

| Condition                                                                       | Proposed response                    |
| ------------------------------------------------------------------------------- | ------------------------------------ |
| Self-service explicitly disabled                                                | `403 TENANT_CREATION_DISABLED`       |
| Active identity not eligible under enabled tenant-creation authorization policy | `403 TENANT_CREATION_NOT_AUTHORIZED` |
| Approved per-identity budget exhausted                                          | `429 TENANT_CREATION_LIMIT_REACHED`  |
| Authorizer, admission guard, identity store, or database unavailable            | `503 SERVICE_UNAVAILABLE`            |
| Identity inactive at the transaction-time recheck                               | `401 UNAUTHENTICATED`                |

These are proposed semantics. The existing tenant route maps
`TenantPostgresDenied` to `404 TENANT_NOT_FOUND`, including the current
repository's inactive-identity denial; the existing tenant repository has no
separate authorizer or admission-denial errors. Implementing the distinctions
requires explicit typed outcomes and API mapping, not reinterpretation of
current behavior.

## 3. Proposed operation contracts

### Create policy

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies`                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Authentication / permission | Verified identity with active tenant membership; `policy:create`.                                                                                                                                                                                                                                                                                                                                                                                             |
| Request                     | Strict `PolicyActionInputSchema`: `{ "name": string, "description"?: string, "rules": PolicyRule[] }`. Name is 1–256 characters, description at most 2,000 characters, and rules at most 1,000. Selector lists contain 1–256 labels of 1–256 characters. Require an `Idempotency-Key` header for this generated-ID create operation. Do not accept client-supplied policy ID, tenant ID, version, state, actor, role, or revision.                            |
| Service reuse               | `createPolicyIdempotently(actor, prepareRequest, verifyDigest, waitMilliseconds)` reuses the service's policy IDs/events and the existing repository transaction. Trusted actor identity comes from the verified principal; the service creates version 1 as a draft.                                                                                                                                                                                         |
| Success                     | First create returns `201` with the `PolicyMutationResponse`, `Location`, and aggregate revision 1. Authorized replay returns `200`, `Idempotency-Replayed: true`, and only `{ "reference": { "tenantId", "policyId", "versionNumber": 1 } }`; it does not return the original policy snapshot. Follow the reference with an authorized GET.                                                                                                                  |
| Concurrency                 | PostgreSQL uniqueness serializes same-scope keys. The reservation statement uses the explicitly configured bounded wait `IDEMPOTENCY_RESERVATION_WAIT_MS`. No default is provided; absent/invalid configuration fails closed. A known reservation timeout returns `409 IDEMPOTENCY_REQUEST_IN_PROGRESS`; unrelated database failures return sanitized `503`. No automatic retries.                                                                            |
| Errors / tenant behavior    | Missing, repeated, comma-combined, malformed or out-of-range keys return `400 INVALID_IDEMPOTENCY_KEY`; malformed/duplicate JSON and schema failures return `400 INVALID_REQUEST`; unauthorized or absent tenant access uses the current non-enumerating authorization response; same key/different digest returns `409 IDEMPOTENCY_KEY_REUSED`; oversized body returns `413`; missing historical HMAC key or persistence dependency returns sanitized `503`. |

### List policies for a tenant

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `GET /v1/tenants/{tenantId}/policies?limit={n}&afterPolicyId={id}`                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Authentication / permission | Verified identity with active tenant membership; `policy:read`.                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Request                     | `limit` defaults to 50 and is bounded to 1–100. `afterPolicyId` is optional and uses the policy identifier schema.                                                                                                                                                                                                                                                                                                                                                                                |
| Response                    | Implemented `200` response: `{ "tenantId", "items": [{ "tenantId", "policyId", "aggregateRevision", "latestVersionNumber", "activeVersionNumber" }], "nextAfterPolicyId": string \| null }`. Each summary includes both IDs; active version is `null` when none exists. Items are ordered by `policyId` and scoped to the requested tenant. The output projection is schema-validated and contains no definitions or lifecycle events.                                                            |
| Implementation status       | **Implemented:** Fastify collection-read route, `PolicyManagementService.listPolicySummaries`, and tenant-scoped PostgreSQL transaction query. API tests and restricted-role PostgreSQL integration tests cover the route and database-backed authorization. Policy mutation routes remain unimplemented.                                                                                                                                                                                         |
| Query and authorization     | The service authorizes `policy:read` in the same transaction, with `policyId` omitted from the authorization request. The repository applies transaction-local tenant RLS context and an explicit tenant filter; it uses the `(tenant_id, policy_id)` primary key and does not load definitions or scan other tenants.                                                                                                                                                                            |
| Concurrency                 | Run authorization and page query in one repository transaction. Query at most `limit + 1`; return no more than `limit` items. If the extra row exists, `nextAfterPolicyId` is the last returned item’s ID; otherwise it is `null`. The cursor is exclusive and is not a snapshot token; later pages may reflect intervening mutations.                                                                                                                                                            |
| Errors / tenant behavior    | `400` invalid path/query or unknown query property; `401` missing/invalid credentials; `404 RESOURCE_NOT_FOUND` for authorization denial or inaccessible tenant (the current authorization error does not distinguish absent/revoked membership from insufficient permission); `503 SERVICE_UNAVAILABLE` for unavailable authenticator, authorization, policy repository, or missing service configuration; `500 INTERNAL_ERROR` for unexpected failures. No rows from another tenant may appear. |

The implemented service and repository projection return `tenantId`,
`policyId`, `aggregateRevision`, latest version number, and active version
number without loading complete version history. The collection route is a
read operation. Policy creation is implemented as a protected HTTP route with
durable idempotency; other policy mutation operations remain proposed and are
not implemented as HTTP routes.

Keyset cursors are positions, not authorization tokens or snapshot handles.
They must be strictly validated (policy ID format, positive version number,
or canonical timestamp plus event ID), but need not identify a row that still
exists. Deleted, stale, or well-formed out-of-range cursors use the same
exclusive comparison and return the next ordered page or an empty page;
malformed cursors return `400 INVALID_REQUEST`. Policy ordering and cursor
comparison must use the same PostgreSQL collation. A cursor value from
another tenant/policy cannot change the mandatory path-derived tenant/policy
filters and cannot authorize access. Concurrent insertions/deletions can
affect later pages; clients requiring a stable export need a separately
designed snapshot contract.

### Retrieve a policy summary

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Method and path             | `GET /v1/tenants/{tenantId}/policies/{policyId}`                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Authentication / permission | Verified identity with active tenant membership; `policy:read`.                                                                                                                                                                                                                                                                                                                                                                                                    |
| Request / response          | No body. Return `{ "tenantId", "policyId", "aggregateRevision", "latestVersionNumber", "activeVersionNumber" }`; `activeVersionNumber` is `null` when the policy has no active version.                                                                                                                                                                                                                                                                            |
| Service reuse / addition    | Implemented: `PolicyRepositoryTransaction.getPolicySummary(tenantId, policyId)` and `PolicyManagementService.getPolicySummary(actor, policyId)`. The service reuses object-scoped `policy:read` authorization and performs the summary projection in that same transaction; it does not load version history or perform separate reads that can return a mixed revision.                                                                                           |
| Concurrency                 | Read-only transactional snapshot; clients use the returned aggregate revision in later mutations.                                                                                                                                                                                                                                                                                                                                                                  |
| Errors / tenant behavior    | Implemented behavior: invalid credentials receive `401`; missing, inactive, suspended, revoked, or unauthorized membership and missing/cross-tenant policies receive generic `404`; authentication, authorization, or database unavailability receives `503`; unexpected failures return generic `500`. The current authorization contract does not distinguish an active member lacking `policy:read` from other denials, so no `403` distinction is implemented. |

### Retrieve policy versions

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `GET /v1/tenants/{tenantId}/policies/{policyId}/versions?limit={n}&afterVersionNumber={n}`                                                                                                                                                                                                                                                                                                                                              |
| Authentication / permission | Verified identity with active tenant membership; `policy:read`.                                                                                                                                                                                                                                                                                                                                                                         |
| Request / response          | `limit` defaults to 50 and is bounded to 1–100; optional `afterVersionNumber` is a positive version integer. Return `{ "tenantId", "policyId", "items": PolicyVersionRecord[], "nextAfterVersionNumber": number \| null }`, ordered by version number ascending. Each existing record contains tenant/policy IDs in its definition and version number, state, revision, actor IDs, and timestamps in lifecycle metadata.                |
| Service reuse / addition    | Implemented: `PolicyRepositoryTransaction.listVersionPage(tenantId, policyId, afterVersionNumber, limit)` and `PolicyManagementService.listVersionPage(actor, policyId, afterVersionNumber, limit)`. The service authorizes `policy:read` and fetches the bounded page in one transaction; the unpaged `listVersions` method is not exposed by this route.                                                                              |
| Concurrency                 | Query at most `limit + 1`, return no more than `limit`; `nextAfterVersionNumber` is the last returned version number iff an extra row exists, otherwise `null`. Cursor is exclusive; pages are not a stable snapshot and newly committed versions may appear on later pages.                                                                                                                                                            |
| Errors / tenant behavior    | Implemented behavior: invalid credentials receive `401`; missing, inactive, suspended, revoked, or unauthorized membership and missing/cross-tenant policies receive generic `404`; authentication, authorization, or database unavailability receives `503`; unexpected failures return generic `500`. The authorization contract does not distinguish an active member lacking `policy:read`, so no `403` distinction is implemented. |

### Retrieve one policy version

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Method and path             | `GET /v1/tenants/{tenantId}/policies/{policyId}/versions/{versionNumber}`                                                                                                                                                                                                                                                                                                                                                                        |
| Authentication / permission | Verified identity with active tenant membership; `policy:read`.                                                                                                                                                                                                                                                                                                                                                                                  |
| Request / response          | No body. Return the existing `PolicyVersionRecord` shape. Its `definition` contains `tenantId`, `policyId`, and string `policyVersion`; `lifecycle` contains numeric `versionNumber`, `state`, `revision`, and lifecycle timestamps. `getVersion` does not return aggregate revision; clients obtain that separately from the policy summary.                                                                                                    |
| Service reuse               | `getVersion(actor, policyId, versionNumber)`.                                                                                                                                                                                                                                                                                                                                                                                                    |
| Concurrency                 | Read-only; the returned lifecycle revision is the precondition for later draft edits or publication.                                                                                                                                                                                                                                                                                                                                             |
| Errors / tenant behavior    | Implemented behavior: invalid credentials receive `401`; missing, inactive, suspended, revoked, or unauthorized membership and missing/cross-tenant policy or version receive generic `404`; authentication, authorization, or database unavailability receives `503`; unexpected failures return generic `500`. The authorization contract does not distinguish an active member lacking `policy:read`, so no `403` distinction is implemented. |

### Update a draft

| Field                       | Contract                                                                                                                                                                                                                                                                                                                             |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Method and path             | `PUT /v1/tenants/{tenantId}/policies/{policyId}/versions/{versionNumber}`                                                                                                                                                                                                                                                            |
| Authentication / permission | Verified identity with active tenant membership; `policy:edit`.                                                                                                                                                                                                                                                                      |
| Request                     | Strict `{ "expectedRevision": integer, "expectedAggregateRevision": integer, "name": string, "description"?: string, "rules": PolicyRule[] }`. The trailing fields are the complete replacement action input, not a partial patch.                                                                                                   |
| Service reuse               | `updateDraft(actor, policyId, versionNumber, expectedRevision, expectedAggregateRevision, actionInput)`.                                                                                                                                                                                                                             |
| Success                     | `200`; `PolicyMutationResponse` with tenant/policy/version IDs, the complete updated draft definition and lifecycle metadata, and committed aggregate revision.                                                                                                                                                                      |
| Concurrency                 | Only a draft can be updated. Both expected revisions must match; success increments version and aggregate revisions. A mismatch returns `409 POLICY_CONFLICT`.                                                                                                                                                                       |
| Errors / tenant behavior    | `400`, `401`, `403` for active member lacking `policy:edit`, `404` for absent/inactive membership or permitted member's missing/cross-tenant resource, `409` for stale revisions or invalid transition, `422` for invalid policy, `503` for unavailable dependencies. Tenant and policy identity cannot be changed through the body. |

### Create a draft version

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies/{policyId}/versions`                                                                                                                                                                                                                                                                                              |
| Authentication / permission | Verified identity with active tenant membership; `policy:edit`.                                                                                                                                                                                                                                                                                         |
| Request                     | Strict `{ "baseVersionNumber": positive integer, "expectedAggregateRevision": positive integer }`.                                                                                                                                                                                                                                                      |
| Service reuse               | `createVersion(actor, policyId, baseVersionNumber, expectedAggregateRevision)`.                                                                                                                                                                                                                                                                         |
| Success                     | `201`; `PolicyMutationResponse` containing `tenantId`, `policyId`, new `versionNumber`, full `PolicyVersionRecord` (including definition, draft lifecycle state/revision/timestamps and `derivedFromVersion`), and incremented aggregate revision.                                                                                                      |
| Concurrency                 | Service checks aggregate revision and allocates the next version transactionally. A stale aggregate revision returns `409`.                                                                                                                                                                                                                             |
| Errors / tenant behavior    | `403` for active member lacking `policy:edit`; `404` for absent/inactive membership or permitted member's missing/cross-tenant base version; `409` for aggregate conflict; `503` for unavailable dependencies. The existing service permits copying any existing version into a draft; do not add a source-state restriction without a domain decision. |

### Validate a draft for publication

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies/{policyId}/versions/{versionNumber}/validation`                                                                                                                                                                                                                                                                                   |
| Authentication / permission | Verified identity with active tenant membership; `policy:publish`.                                                                                                                                                                                                                                                                                                      |
| Request                     | Strict `{ "expectedRevision": positive integer }`.                                                                                                                                                                                                                                                                                                                      |
| Service reuse               | `validateDraftForPublication(actor, policyId, versionNumber, expectedRevision)`.                                                                                                                                                                                                                                                                                        |
| Success                     | `200`; proposed API projection `{ "tenantId", "policyId", "versionNumber", "valid": true, "revision" }`, derived from the route's verified actor context and existing result `{ "valid": true, "policyId", "versionNumber", "revision" }`. This service result contains no tenant ID, definition, or aggregate revision; those are not implied by the service response. |
| Concurrency                 | Validates the current draft and revision but does not publish or reserve the revision. Publication must repeat validation within its own mutation transaction.                                                                                                                                                                                                          |
| Errors / tenant behavior    | `403` for active member lacking `policy:publish`; `404` for absent/inactive membership or permitted member's missing/cross-tenant version; `409` on changed revision or invalid transition; `422` on invalid definition; `503` if authorization/database is unavailable.                                                                                                |

### Publish a draft

| Field                       | Contract                                                                                                                                                                                                                                                                                  |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies/{policyId}/versions/{versionNumber}/publication`                                                                                                                                                                                                    |
| Authentication / permission | Verified identity with active tenant membership; `policy:publish`.                                                                                                                                                                                                                        |
| Request                     | Strict `{ "expectedDraftRevision": positive integer, "expectedAggregateRevision": positive integer, "reason"?: PolicyLifecycleReason }`. The optional reason is one of `ADMINISTRATIVE_REQUEST`, `POLICY_REPLACED`, `SECURITY_CONCERN`, or `ROLLBACK`.                                    |
| Service reuse               | `publish(actor, policyId, versionNumber, expectedDraftRevision, expectedAggregateRevision, reason)`.                                                                                                                                                                                      |
| Success                     | `200`; `PolicyMutationResponse` containing IDs, full activated `PolicyVersionRecord` (definition and lifecycle state/revision/timestamps), and committed aggregate revision. If a prior version was superseded, it remains available through version/history reads.                       |
| Concurrency                 | Publication revalidates the draft in the same transaction, checks both expected revisions, atomically activates the draft, supersedes any previous active version, and persists the matching lifecycle events.                                                                            |
| Errors / tenant behavior    | `403` for active member lacking `policy:publish`; `404` for absent/inactive membership or permitted member's missing/cross-tenant version; `409` for stale revisions or invalid transition; `422` for invalid definition; `503` on dependency failure. No policy is activated on failure. |

### Disable an active version

| Field                       | Contract                                                                                                                                                                                                                                           |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies/{policyId}/versions/{versionNumber}/disable`                                                                                                                                                                 |
| Authentication / permission | Verified identity with active tenant membership; `policy:disable`.                                                                                                                                                                                 |
| Request                     | Strict `{ "expectedActiveRevision": positive integer, "expectedAggregateRevision": positive integer, "reason": PolicyLifecycleReason }`. Reason is one of `ADMINISTRATIVE_REQUEST`, `POLICY_REPLACED`, `SECURITY_CONCERN`, or `ROLLBACK`.          |
| Service reuse               | `disable(actor, policyId, versionNumber, expectedActiveRevision, expectedAggregateRevision, reason)`.                                                                                                                                              |
| Success                     | `200`; `PolicyMutationResponse` containing IDs, full disabled `PolicyVersionRecord` (definition and lifecycle state/revision/timestamps), and committed aggregate revision.                                                                        |
| Concurrency                 | Only the matching active version/revisions can be disabled. The operation removes active selection; it must not select a permissive fallback. State change and event commit atomically.                                                            |
| Errors / tenant behavior    | `403` for active member lacking `policy:disable`; `404` for absent/inactive membership or permitted member's missing/cross-tenant version; `409` for stale revisions or invalid transition; `400` for invalid reason; `503` on dependency failure. |

### Roll back to a historical definition

| Field                       | Contract                                                                                                                                                                                                                                    |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `POST /v1/tenants/{tenantId}/policies/{policyId}/rollback`                                                                                                                                                                                  |
| Authentication / permission | Verified identity with active tenant membership; `policy:rollback`.                                                                                                                                                                         |
| Request                     | Strict `{ "sourceVersionNumber": positive integer, "expectedAggregateRevision": positive integer }`.                                                                                                                                        |
| Service reuse               | `rollback(actor, policyId, sourceVersionNumber, expectedAggregateRevision, "ROLLBACK")`. The server supplies the existing enum value because the current service requires a reason argument but validates and does not persist that reason. |
| Success                     | `201`; `PolicyMutationResponse` containing IDs, the full new draft `PolicyVersionRecord` (including `derivedFromVersion` and lifecycle metadata), and committed aggregate revision. The source version is not reactivated or modified.      |
| Concurrency                 | The source must be superseded or disabled; the aggregate revision must match. The new draft and lifecycle events commit atomically.                                                                                                         |
| Errors / tenant behavior    | `403` for active member lacking `policy:rollback`; `404` for absent/inactive membership or permitted member's missing/cross-tenant source; `409` for stale revisions or ineligible source state; `503` on dependency failure.               |

The current rollback event records `ROLLBACK_DRAFT_CREATED` and the related
version, not a caller-supplied rationale. The API must not imply that a
rollback explanation is retained. If a business reason must be captured,
that requires a separately reviewed domain/event contract change.

### Retrieve lifecycle events

| Field                       | Contract                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method and path             | `GET /v1/tenants/{tenantId}/policies/{policyId}/events?limit={n}&afterTimestamp={timestamp}&afterEventId={id}`                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Authentication / permission | Verified identity with active tenant membership; `policy:read`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Request / response          | `limit` defaults to 50 and is bounded to 1–100. Cursor fields `afterTimestamp` and `afterEventId` must be supplied together or omitted together. `afterTimestamp` must be an ISO datetime with offset and `afterEventId` must match the existing event identifier schema. Return `{ "tenantId", "policyId", "items": PolicyLifecycleEvent[], "nextCursor": { "timestamp", "eventId" } \| null }`. Existing events include policy, version, actor, action, outcome, reason, revision/aggregate revision when available, and timestamp.         |
| Service reuse / addition    | **Implemented:** `PolicyManagementService.listEventPage(actor, policyId, afterCursor, limit)` authorizes `policy:read`, verifies parent-policy existence, and retrieves the bounded page within one repository transaction. `PolicyRepositoryTransaction.listEventPage` uses explicit tenant/policy predicates and the existing `(tenant_id, policy_id, event_timestamp, event_id)` index; transaction-local tenant context also applies PostgreSQL RLS. The older `listEvents` operation remains unbounded and is not exposed by this route. |
| Concurrency                 | **Implemented:** Query by the strict exclusive tuple `(event_timestamp, event_id)` and fetch at most `limit + 1`; return no more than `limit`. `nextCursor` is the last returned event tuple iff an extra row exists, otherwise `null`. Timestamps retain PostgreSQL microsecond precision in the cursor. Pages are not a fixed snapshot; later events may appear in later requests.                                                                                                                                                          |
| Errors / tenant behavior    | **Implemented:** invalid credentials receive `401`; missing, inactive, suspended, revoked, or unauthorized membership and missing/cross-tenant policies receive generic `404`; invalid paths or cursors receive `400`; authentication, authorization, or database unavailability receives `503`; unexpected failures return generic `500`. The current authorization contract does not distinguish an active member lacking `policy:read`, so no `403` distinction is implemented.                                                            |

## 4. Retry and idempotency contract

Policy creation now implements the key format, canonical request digest,
atomic persistence, bounded concurrency, and reference-only replay specified
in [Durable API idempotency v1](idempotency-v1.md). Other policy and tenant
creation operations do not use idempotency; tenant creation remains excluded.

Reads (`GET` summary, policy versions, lifecycle events, and paged lists) are
idempotent with respect to state, though later reads can observe newer
committed state.
`POST .../validation` does not mutate policy state; repeating it with the same
revision is safe while the draft remains unchanged. Authorization-denial
events are a separate existing service behavior and are not an idempotency
guarantee.

The state-changing operations use revision preconditions:

| Operation            | Duplicate/retry behavior after an ambiguous timeout                                                                                                                                                                                                                                                                                                                                         | Safe reconciliation                                                                                                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Create policy        | Requires an `Idempotency-Key` when implemented. First success returns `201`; an authorized replay with the same key and canonical request returns `200` with a stable resource reference, not the original response snapshot. Same key with a different request returns `409 IDEMPOTENCY_KEY_REUSED`. Replay reauthenticates and reauthorizes current policy:create and policy:read access. | Replay the same key/request after durable idempotency has been implemented. Before then, do not retry automatically; no guaranteed safe reconciliation exists because the generated policy ID and response may be lost. |
| Update draft         | Replaying the same expected version and aggregate revisions cannot apply a second update; after a committed first attempt it returns conflict or transition error.                                                                                                                                                                                                                          | Read the summary, target version, and events; compare revisions, content, actor, and event. Concurrent matching changes can make attribution uncertain.                                                                 |
| Create draft version | Replaying the old expected aggregate revision cannot allocate a second version; it returns conflict after the first commit.                                                                                                                                                                                                                                                                 | Read version pages and lifecycle events for a draft derived from the requested base and compare actor/revisions. Concurrent version creation can make attribution uncertain.                                            |
| Publish              | Replaying the old draft/aggregate revisions cannot publish twice; it returns conflict or invalid transition after commit.                                                                                                                                                                                                                                                                   | Read the version, summary, and lifecycle events to inspect resulting state and revisions; concurrent actions can make attribution uncertain.                                                                            |
| Disable              | Replaying the old active/aggregate revisions cannot disable twice; it returns conflict or invalid transition after commit.                                                                                                                                                                                                                                                                  | Read the version, summary, and lifecycle events to inspect resulting state and revisions; concurrent actions can make attribution uncertain.                                                                            |
| Rollback             | Replaying the old aggregate revision cannot create another draft; it returns conflict after the first commit.                                                                                                                                                                                                                                                                               | Read version pages and events for a new draft derived from the source; concurrent rollback/version creation can make attribution uncertain.                                                                             |

For revision-guarded operations, clients must not blindly retry based on a
timeout or a `503` received while the database was committing; in either case
the operation may have committed even if the response was lost. Reconcile
with `GET` of the policy summary, target version, paged
versions, and/or lifecycle events, then compare the committed revisions,
state, actor, and event to the intended operation. Another authorized actor
may have performed a concurrent operation, so a matching state alone is not
proof that this request committed. The key-guarded create can be reconciled by
replaying the same key and request once its durable idempotency behavior is
implemented.

The protected policy-create route maps tenant, verified identity, key
fingerprint, canonical request digest, and stable resource reference. The
operation-specific PostgreSQL record commits atomically with the policy,
initial version, and lifecycle event. Retention and operational sign-offs
remain open as recorded in [Durable API idempotency v1](idempotency-v1.md).

The underlying tenant repository operation generates a server-side tenant ID
and has no idempotency contract; its HTTP route is currently hard-disabled.
A tenant-create abuse budget would not prevent duplicate tenants after an
ambiguous timeout. Tenant-create
idempotency is a separate operation-specific transaction record in the
proposed [durable design](idempotency-v1.md), requiring the same explicit
review and implementation. Neither proposal enables self-service or changes
the current tenant-creation warning.

## 5. Transaction, authorization, and error boundary

For every operation, the intended flow is:

```text
verified JWT
  -> internal active identity
  -> route tenant selector (untrusted)
  -> actor context from verified identity + selected tenant
  -> current active membership/role check inside PolicyRepository.transact
  -> policy service operation
  -> tenant-scoped PostgreSQL repository operation
  -> state and successful lifecycle event commit together
```

The transaction-bound membership lookup locks identity, membership, and tenant
rows as implemented by the existing PostgreSQL authorization transaction.
Revocation therefore serializes with a policy operation according to which
transaction obtains the locks first. API middleware may authenticate before
the route handler, but it must not replace this current database authorization
check.

For policy creation, after bearer authentication and trusted actor construction,
the transaction checks current `policy:create` membership before strict raw
JSON parsing, schema validation, RFC 8785 canonicalization, key fingerprinting,
and HMAC generation. It reserves the key, writes the policy/version/event,
completes the reference-only outcome, and commits all writes together. Replay
verifies the stored historical HMAC key and digest, rechecks `policy:read`
authorization, and verifies the referenced tenant/policy/version before
returning the reference. The configured wait is supplied by
`IDEMPOTENCY_RESERVATION_WAIT_MS`; missing configuration fails closed, and
there is no implicit timeout or transaction retry.

For object routes, the service emits its existing authorization-failure event
after an authorization denial/unavailability using a separate repository
transaction. This is not a successful lifecycle mutation. If that append also
fails, the request must still fail closed and return only the safe API error;
tests must establish the expected persistence/error behavior. Do not misstate
these per-policy events as comprehensive or tamper-proof audit.

Map `PolicyManagementError` and `PolicyRepositoryConflict` explicitly. Do not
catch all errors as success, return a default policy, or include internal
database/stack detail. Database unavailability must produce a safe `503`.
Unexpected/corrupt-record errors are logged with request ID and error class
only; no token, actor claims, policy body, SQL, or event payload.

The policy API manages security configuration only. It does not intercept
agent/tool execution, issue grants, create an execution token, or make an
evaluation decision an execution authorization.

## 6. Tenant-creation admission recommendation

### Current behavior

`POST /v1/tenants` now authenticates the request and then returns
`403 TENANT_CREATION_DISABLED`, regardless of configured persistence or
request body. No configuration enables this route. The repository transaction
still implements atomic tenant, initial-owner-membership, and event creation,
but the API no longer exposes that operation. No tenant-create permission,
admission guard, durable quota, or rate limit is implemented. `buildApp` does
not enable `trustProxy` by default; the production server passes empty Fastify
options.

The route remains disabled until an approved admission design is implemented,
configured fail-closed, and verified. This hard-disabled route is an interim
fail-closed control, not an admission guard or approval of ADR-0005.

Authentication proves an identity; it is not an abuse control. Tenant
membership permissions govern operations inside an existing tenant and must
not authorize or silently enable creation of additional tenants.

### Recommended architecture (proposed, not accepted or implemented)

1. **Disabled by default.** Treat self-service tenant creation as disabled
   unless a dedicated `TenantCreationAuthorizer` explicitly permits the
   verified internal identity and a separate `TenantCreationAdmissionGuard`
   confirms that the feature is enabled with a valid abuse policy. The
   existing API must not become self-service merely because JWT
   authentication is configured.
2. **Require an explicit, reviewed policy to enable it.** If the operator
   enables self-service, startup/config validation must require the admission
   `TenantCreationAuthorizer`, admission guard, and a product/security-approved
   per-identity limit and time window. Do not supply defaults for the limit or
   window. Missing or malformed values with the enable flag set must prevent
   server startup or keep the route closed; they must never fall back to
   unlimited creation.
3. **Evaluate creation authorization against current trusted state.** The
   authorizer must receive the verified internal identity ID, not JWT
   membership/role claims or a caller-supplied identity. Invoke it through a
   narrow transaction-scoped capability in the same PostgreSQL transaction
   as the active-identity recheck and tenant creation. Database-backed
   eligibility must read current state under an appropriate lock/version
   boundary. If the eligibility source cannot participate in that transaction,
   its freshness, revocation, and outage semantics require a separate approved
   design; until then self-service stays disabled.
4. **Enforce a durable per-identity budget atomically.** Use a narrow
   transaction-scoped admission capability invoked by the tenant repository
   inside the same transaction that verifies the active identity and creates
   the tenant, owner membership, and tenant-created event. A durable
   PostgreSQL usage record must serialize concurrent attempts for one
   identity and be incremented only if the approved budget remains. Any
   admission failure, quota exhaustion, or transaction failure rolls back the
   usage increment and all tenant writes. Add an additive migration and
   backfill/initialization strategy; do not edit applied migration history.
5. **Separate tenant creation from existing tenant RBAC.** The
   `TenantCreationAuthorizer` decides whether this active internal identity
   may create a tenant under the explicit deployment policy. The admission
   guard limits abuse. Neither decision is a tenant membership role or a
   substitute for membership checks on later tenant/policy operations.
6. **Do not use IP controls in this design.** Do not read
   `X-Forwarded-For`, `Forwarded`, or caller-supplied IP fields as authority.
   The proposed durable identity budget does not need an IP address. If
   deployment-specific IP controls are later selected, configure the exact
   trusted proxy boundary explicitly, derive the address only through that
   boundary, keep Fastify proxy trust disabled otherwise, and test spoofed
   headers from untrusted peers. Proxy trust does not replace durable
   cross-replica admission state.
7. **Fail closed.** Disabled means no tenant creation and returns
   `403 TENANT_CREATION_DISABLED`. Missing or invalid enabled-policy
   configuration or missing authorizer fails startup or leaves the route
   closed; if detected after startup, return a generic `503`. An unavailable
   guard or PostgreSQL store returns a generic `503` and creates no tenant.
   Exhausted budget returns `429 TENANT_CREATION_LIMIT_REACHED` without
   exposing internal counters. Emit a `Retry-After` value only if the approved
   window/reset time is reliable. Never bypass the guard on dependency
   failure.

Until the enablement policy, limit, window, ownership/change authority, and
recovery behavior are approved, the recommended operational state is to leave
self-service disabled. An operator-controlled provisioning workflow is a
possible interim alternative, but no such operator route or workflow has been
found in the current repository; it must not be described as implemented.
This proposal and its unresolved decisions are recorded in
[ADR-0005](decisions/ADR-0005-tenant-creation-admission-guard.md), whose
status is Proposed.

### Alternatives and residual risks

- **Authentication-only self-service:** rejected; an authenticated user can
  create tenants without a durable abuse boundary.
- **IP-only edge limit:** not recommended as the application control. It
  depends on deployment topology and explicit proxy trust; forwarded headers
  are spoofable without that boundary and edge limits alone are not a durable
  per-identity decision across replicas.
- **In-memory/application-local limiter:** rejected for the proposed
  self-service guard because replicas/restarts do not share durable state and
  outages can accidentally permit requests.
- **Operator-controlled provisioning:** safest interim option only after an
  actual approved workflow exists; none is currently implemented.
- **Residual risk:** identity farming can evade a per-identity budget.
  Preventing network-level or coordinated abuse may require a separately
  approved trusted-edge policy. This design does not claim a generic
  platform-wide rate limiter or comprehensive abuse prevention.

## 7. Required integration and security tests

The API and service implementation must include:

- Route-level allow and deny cases for each of the six policy permissions
  across all six current tenant roles; assert the existing role matrix rather
  than changing it.
- Successful and denied cases for every operation, including missing,
  malformed, expired/revoked identity and unavailable authentication.
- Active membership checks and revocation behavior during a policy
  transaction; all cross-tenant path-ID substitutions return the same
  non-enumerating response and do not read or mutate foreign data.
- Draft revision and aggregate revision conflicts, version allocation races,
  concurrent publication/update/disable, duplicate operations, and repository
  conflict mapping using PostgreSQL concurrency tests.
- State and lifecycle event atomicity: injected event insert/commit failure
  leaves no partial policy mutation; a failure to append a denied-operation
  event must not turn a denied operation into success.
- Database unavailability and authorization-store failure tests. No cached
  permission or policy state is used as a permissive fallback.
- Strict request validation for unknown fields, malformed JSON, invalid path
  and query values, invalid policy semantics, wrong content type, and
  oversized body; verify stable error envelopes and secret/policy canaries
  are absent from response and logs.
- Tenant list, version page, and event page tests proving keyset boundaries,
  stable ordering, bounded results, tenant scoping, and no unbounded
  in-memory pagination.
- Tenant creation with self-service disabled, missing/malformed enabled
  configuration, guard unavailable, database unavailable, exhausted limit,
  concurrent attempts at the limit, and failure after usage reservation.
  Assert no tenant, owner membership, event, or usage increment survives a
  failed transaction.
- Trusted-proxy configuration and spoofing cases if any later implementation
  introduces IP-based behavior. Under this recommendation, forwarded headers
  are ignored and are not an admission input.

## 8. Requirement and threat implications

These references remain assigned as in the existing security baseline; this
specification does not claim satisfaction:

| Reference                                                      | Phase 1.6/1.7 implication                                                                                                                                                                                        |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SEC-AGENT-003`                                                | Its agent/delegation enforcement implications are not supplied by a policy-management API. Runtime agent identity, grants, and action enforcement remain deferred; do not mark it satisfied here.                |
| `SEC-PLAT-001`                                                 | Verify configured bearer-token rejection on protected routes. Session lifecycle, MFA/step-up, and a live provider remain gaps; do not claim full satisfaction.                                                   |
| `SEC-PLAT-010`                                                 | Remains assigned to Phase 10. The narrow tenant-create gate is a Phase 1.6 release boundary for self-service, not a reassignment or implementation of platform-wide rate/resource controls.                      |
| `SEC-TEST-001`                                                 | Preserve the source discrepancy: requirement text identifies Phase 1.4 while the mapping table identifies Phase 6. Phase 1.7 records evidence and the discrepancy without changing the identifier or assignment. |
| `SEC-PLAT-002/003/004/007`, `SEC-DATA-003`, `SEC-TEST-002/004` | Apply the specified authorization matrix, tenant isolation, lifecycle integrity, validation, and test evidence to these routes; design text alone is not mitigation evidence.                                    |
| `TM-PLAT-001/002/003/004/011`, `R-001/R-002/R-003/R-004/R-011` | Relevant API exposure, authorization, cross-tenant, policy lifecycle, and exhaustion risks remain open until implementation and verification evidence are recorded.                                              |

Phase 1.7 must create the requirements-to-test evidence matrix using the
existing identifiers, priorities, and phase assignments. It must distinguish
implemented-and-tested, partial, not implemented, and unverified outcomes.
Requirements assigned to later phases stay deferred unless an approved
decision changes them.

## 9. Related decisions and exclusions

This proposal reuses:

- [ADR-0002 — Separate policy lifecycle management from evaluation](decisions/ADR-0002-policy-management-boundary.md).
- [ADR-0003 — PostgreSQL for durable policy lifecycle persistence](decisions/ADR-0003-postgresql-policy-persistence.md).
- [ADR-0004 — External JWT identity and database-backed tenant authorization](decisions/ADR-0004-identity-and-authorization.md).
  [ADR-0005 — Fail-closed admission for self-service tenant creation](decisions/ADR-0005-tenant-creation-admission-guard.md).
  [ADR-0006 — Durable API idempotency records](decisions/ADR-0006-durable-api-idempotency.md).

ADR-0004's restriction on policy APIs was scoped to its Phase 1.4 identity
foundation; this Phase 1.6 proposal composes that foundation without replacing
its identity or transaction-bound authorization decisions. The new
tenant-create guard is a proposed, separate admission decision and does not
change the existing tenant membership role mapping.

Explicitly out of scope are runtime agent interception, tool execution,
execution grants, independent human approval, agent discovery/registration,
risk scoring, comprehensive audit analytics, web console, billing, enterprise
SSO, production deployment, and general platform-wide rate limiting. A policy
evaluation result is not an execution token.
