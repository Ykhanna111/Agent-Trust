# Identity, tenant membership, and authorization v1

## Status and boundaries

Phase 1.4 adds reusable identity verification and membership authorization
foundations. It does not configure a real external identity provider or expose
policy management APIs. In the Phase 1.4 boundary, `GET /health` remains
public and `GET /v1/me` is the only authenticated route. Phase 1.5 later adds
authenticated tenant creation and membership administration routes. Phase 1.6
adds protected policy reads and policy creation with durable idempotency; other
policy mutation and runtime action routes remain absent.

The dependency direction is:

- `@agenttrust/identity` owns JWT verification, principal types, role mapping,
  authentication errors, and the policy authorization adapter.
- `@agenttrust/policy-management` remains provider/database-independent. Its
  transaction port exposes only a narrow membership-authorization operation.
- `@agenttrust/policy-postgres` persists identities, tenants, memberships and
  policy aggregates, and implements the transaction-scoped membership lookup.
- `apps/api` composes those ports when configured. Importing packages does not
  open connections.

No client request can supply an actor ID, identity issuer, role, or permission
grant. `createPolicyActorContext` accepts a verified internal principal and a
requested tenant ID; the production authorization adapter then checks that
identity's current membership in PostgreSQL.

## Authentication and provider contract

The API accepts only `Authorization: Bearer <JWT>` access tokens. It does not
accept query-string tokens or cookies. Configuration uses `AUTH_ISSUER`,
`AUTH_AUDIENCE`, `AUTH_JWKS_URL`, `AUTH_CLOCK_TOLERANCE_SECONDS`, and
`AUTH_MAX_TOKEN_AGE_SECONDS`. The issuer and API audience are exact configured
values. Remote JWKS URLs must use HTTPS. HTTP is accepted only for an explicit
loopback test endpoint while `NODE_ENV=test`; production configuration cannot
enable this exception.

`jose` verifies the signature and issuer, audience, required `sub`, `iat`, and
`exp`, `nbf` when present, and maximum token age. It allows only asymmetric
`RS256` and `ES256` and requires the RFC 9068 access-token type `at+jwt`, so an
OIDC ID token with the ordinary `JWT` type is not accepted. The provider must
issue access tokens for the AgentTrust API audience, use this access-token
type, and publish appropriate signing keys at the configured JWKS URL.

The remote JWKS resolver uses a 5-second timeout, 30-second unknown-key
cooldown, and 10-minute cache age. Unknown keys can trigger refresh after the
cooldown, allowing key rotation without an unbounded fetch on every unknown
`kid`. No `jku` or `x5u` token header is used. Oversized/malformed tokens,
unsupported algorithms, claim failures, and bad signatures fail closed.
JWKS/network failures become generic service-unavailable responses; token
verification details and raw JWTs are not returned or logged.

`/v1/me` authenticates on every request. An absent/invalid token returns a
generic 401. Authentication or identity persistence unavailable returns a
generic 503. If authentication is not configured, protected routes remain
unavailable and do not become anonymous. `/health` reports only process
responsiveness and remains independent of identity-provider/database status.

The service is stateless and does not issue or store sessions or refresh
tokens. An external provider must be configured before production
authentication. Provider key issuance, audience configuration, account
recovery, MFA/step-up, and provider-side revocation are operational
dependencies, not delivered here.

## Internal identity and tenant records

After successful cryptographic JWT verification, the identity repository
resolves the exact `(issuer, subject)` pair to a stable internal identity ID.
The database enforces uniqueness of that pair. New verified identities may be
created with active account status, but receive no membership, role, tenant,
or policy permission automatically. Suspended/revoked internal identities
are rejected.

Migration `0002_identity_tenant_membership.sql` creates tenant,
`external_identities`, and `tenant_memberships` tables. Existing policy tenant
IDs are backfilled to active tenant rows before `policies.tenant_id` receives a
foreign key. Existing policy records, versions, and events are not rewritten.
Migration `0003_membership_lock_capabilities.sql` adds the narrow lock
capability described below.

Memberships are unique per `(tenant_id, identity_id)` and store one of the
roles `owner`, `admin`, `policy_manager`, `developer`, `auditor`, or `viewer`,
one of `active`, `suspended`, or `revoked`, a revision, and timestamps.
Inactive tenants and non-active memberships are omitted from usable
membership results. No public membership/role provisioning endpoint exists.
Initial tenant ownership must later be established by a reviewed,
attributable administrative provisioning process, not by self-service join or
a built-in administrator.

## Role-to-permission mapping

Only the following mapping is recognized; unknown role strings deny:

| Role             | `policy:create` | `policy:read` | `policy:edit` | `policy:publish` | `policy:disable` | `policy:rollback` |
| ---------------- | --------------- | ------------- | ------------- | ---------------- | ---------------- | ----------------- |
| `owner`          | Yes             | Yes           | Yes           | Yes              | Yes              | Yes               |
| `admin`          | Yes             | Yes           | Yes           | Yes              | Yes              | Yes               |
| `policy_manager` | Yes             | Yes           | Yes           | Yes              | Yes              | Yes               |
| `developer`      | Yes             | Yes           | Yes           | No               | No               | No                |
| `auditor`        | No              | Yes           | No            | No               | No               | No                |
| `viewer`         | No              | Yes           | No            | No               | No               | No                |

This mapping is centralized in `@agenttrust/identity` and tested for every
role/permission pair. It is not a custom-role or enterprise IAM system.

## PostgreSQL RLS and tenant isolation

The identity, tenant, and membership tables use forced row-level security in
addition to tenant-aware foreign keys and repository queries:

- External identity resolution sets verified issuer and subject using
  transaction-local `set_config(..., true)` before looking up or inserting
  their mapping.
- After resolution, internal identity ID is set transaction-locally to read
  that identity's own memberships.
- Tenant rows are visible only where the current identity has an active
  membership; membership and tenant status are checked by application queries.
- Policy tables retain their existing tenant-scoped RLS. Policy authorization
  selects the active identity, active membership, and active tenant for the
  requested tenant.

Transaction-local settings clear on commit/rollback before a pooled connection
is reused. Tests exercise cross-identity reads and context cleanup with the
restricted non-owner application role, which is not superuser and does not
have `BYPASSRLS`.

RLS is defense in depth, not authentication: the application database role
can set these context values. The API must only set them from a verified
principal and must not accept role/membership assertions from a request.
Database administrators remain privileged.

The adapter needs row locks on identity, tenant, and membership rows so a
concurrent account, tenant, or membership revocation cannot race a protected
policy operation. PostgreSQL requires UPDATE privilege to use `SELECT FOR
SHARE`; the app role therefore receives column-level UPDATE only on an
otherwise-unused `lock_marker`. A database trigger rejects any change to that
marker. The role receives no UPDATE privilege on account status, tenant
status, membership status, or membership role.

## Transaction-bound policy authorization and revocation

The policy management service invokes its authorization port inside the
repository transaction and passes only a narrow transaction-scoped
authorization capability (never a raw PostgreSQL client). The PostgreSQL
implementation sets the internal identity/tenant context and selects the
identity, membership, and tenant `FOR SHARE`. It requires all three statuses
to be active, then checks the deterministic role mapping.

The share locks are held until the same transaction commits or rolls back the
policy mutation and lifecycle events. Revocation/role/status updates take
conflicting row locks: if a protected operation acquires its locks first, it
finishes before revocation commits; if revocation commits first, the operation
observes the inactive membership/account/tenant and is denied. Integration
tests run a real concurrent publication/revocation using independent database
connections and verify that subsequent actions are denied.

Authorization denials roll back the protected transaction. A generic failed
authorization lifecycle event may be appended in a separate transaction after
the rollback; no policy mutation or successful lifecycle event is committed.
The production authorization adapter is present as a reusable service
component. Phase 1.6 protected read routes and policy creation invoke it within
the policy management transaction; other policy mutation routes remain
unimplemented.

## API representation and error boundaries

`GET /v1/me` returns only the internal identity ID, verified issuer/subject,
active status, and active tenant membership IDs/roles. It never returns a JWT,
raw claims, JWKS, signing keys, or authentication configuration. Identity
service and database error details are mapped to generic messages. Authorization
headers remain redacted by Fastify logging; authentication failures log no
token or subject.

Phase 1.4 added no policy route or public tenant selector. Phase 1.5 adds
membership administration routes, and Phase 1.6 adds protected policy reads
and policy creation with durable idempotency. Other policy mutation routes
remain unimplemented. No role claims from clients are trusted; policy routes
construct their actor from the verified principal, treat any requested tenant
as untrusted, and execute the service's transaction-bound authorization.

## Verification and limitations

## Tenant onboarding extension

Phase 1.5 uses the same verified internal principal and database-backed role
model for tenant and membership operations. `POST /v1/tenants` currently
authenticates and then returns `403 TENANT_CREATION_DISABLED`; authentication
and `/v1/me` do not create a tenant. The underlying repository transaction is
not exposed through the disabled route pending approved admission controls.
The creator identity is locked and inserted as the initial owner in the same
transaction as the tenant and creation event.

Tenant and membership routes extend the centralized role matrix with
`tenant:read`, `membership:read`, `membership:create`, `membership:update`,
`membership:suspend`, and `membership:revoke`. Only an owner may assign
`admin`; owners are protected from role/lifecycle modification and no
self-role or self-provision operation is accepted.

All membership mutations verify expected revisions and append lifecycle events
inside the mutation transaction. RLS now has tenant- and role-context policies
for membership reads/writes, while database membership checks remain
authoritative.

Tests use generated local RSA/EC keys and a loopback JWKS server; no real
provider or provider credentials are used. Unit coverage includes claim,
signature, algorithm, expiration, `nbf`, size, key-rotation, and JWKS outage
cases. Real PostgreSQL integration tests use a restricted app role for
identity creation/resolution, no implicit membership, membership/tenant
statuses, RLS, database role restrictions, cross-tenant authorization,
revocation concurrency, and authenticated `/v1/me` behavior.

This foundation does not prove a production tenant boundary. A real provider,
its tenant/account lifecycle synchronization, database least-privilege
provisioning, TLS, backups, monitoring, tenant-creation abuse controls,
rate limits, MFA/step-up, comprehensive audit, and independent security
assessment remain future work. Phase 1.5 implements owner/admin membership
provisioning for existing identities; email invitations and provider-driven
provisioning are not implemented.
