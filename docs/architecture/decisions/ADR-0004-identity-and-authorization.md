# ADR-0004: External JWT identity and database-backed tenant authorization

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

The policy lifecycle and PostgreSQL adapter support tenant-scoped persistence,
but the API had no cryptographically verified caller identity or trusted
membership authority. Policy management checked authorization before opening
its mutation transaction, leaving a revocation time-of-check/time-of-use
window. The platform needs an identity boundary before public policy routes
are introduced without creating home-grown passwords, sessions, or token
cryptography.

## Decision

Use an externally operated OIDC-compatible issuer and validate signed API
access tokens with `jose`. Require exact configured issuer/audience,
asymmetric RS256/ES256, `at+jwt`, subject, issue/expiry times, and normal JWT
time claims. Fetch signing keys only from a configured HTTPS JWKS endpoint;
allow loopback HTTP only in explicit automated tests.

Map verified `(issuer, subject)` to an internal identity and derive tenant
roles/permissions exclusively from PostgreSQL membership records. Do not
automatically create tenant memberships or tenants. Centralize the fixed
initial role mapping in `@agenttrust/identity`.

Perform policy authorization inside the same repository transaction as its
mutation. Use a narrow transaction-scoped membership lookup that locks the
identity, membership, and tenant rows; do not expose a database client to
domain services. Add versioned forward migrations with tenant backfill and
forced RLS.

Expose only public `/health` and protected `/v1/me`. Do not add login UI,
membership provisioning, policy APIs, or runtime enforcement in this phase.

## Consequences

- Token verification is cryptographic and provider-neutral, but production
  authentication remains unavailable until a trusted external provider is
  configured.
- The database is the authority for internal account/membership state; new
  authenticated identities have no tenant permissions.
- Membership/account/tenant revocation serializes against policy operations
  according to the order in which the operation obtains row locks.
- The application role can set transaction-local RLS context, so RLS is
  defense in depth and not proof of identity.
- The app role receives only column-level UPDATE on an immutable lock marker
  to satisfy PostgreSQL's row-lock privilege requirement; it cannot edit
  identity, tenant, or membership security state.
- The implementation does not supply user onboarding, administrative
  membership provisioning, sessions, MFA, backups, production operations, or
  public policy APIs.

## Alternatives considered

- **Home-grown passwords or JWT signing:** rejected; authentication
  cryptography and credential lifecycle belong to a maintained identity
  provider.
- **Trust role/tenant claims in client JWTs:** rejected; role and tenant
  membership must reflect current internal database state and be revocable.
- **Authorize in Fastify middleware only:** rejected; membership could be
  revoked between middleware and mutation.
- **Expose a raw database transaction/client to policy domain code:** rejected;
  a narrow transaction-scoped authorization capability preserves package
  boundaries.
- **Implement tenant/member self-service now:** rejected; it would permit
  unsafe self-assignment before a reviewed provisioning process exists.
