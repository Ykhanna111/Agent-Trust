# System overview

## Current structure

- `apps/web`: Next.js App Router application with a responsive, static
  application shell and generic error/not-found boundaries.
- `apps/api`: Fastify process with validated environment configuration,
  public `/health`, protected identity, tenant/membership, and policy read
  routes, safe error responses, and signal-driven shutdown. Policy mutation
  routes are not exposed.
- `packages/contracts`: Zod schemas and inferred TypeScript types shared by
  workspace applications.
- `packages/policy-engine`: a pure, versioned-policy evaluator with strict
  Zod validation, deterministic matching, and default-deny results. It has no
  persistence or API/runtime integration.
- `packages/policy-management`: a separate lifecycle domain package that
  depends on the policy engine and defines transaction-scoped authorization
  and repository ports. It retains a test-only in-memory adapter.
- `packages/policy-postgres`: explicit PostgreSQL persistence for policy
  lifecycle aggregates/events and identity/tenant memberships, with
  tenant-scoped queries, forced RLS, SQL constraints, and a versioned
  migration runner. It also provides tenant onboarding and membership
  lifecycle repositories. The API conditionally instantiates the policy
  repository and connects the protected read routes when configured.
- `packages/identity`: OIDC JWT access-token verification, internal identity
  resolution contracts, fixed membership role/permission mapping, and
  transaction-aware policy authorization.

The workspace is TypeScript-first and uses pnpm. PostgreSQL is used by the
policy and identity persistence adapters and their CI integration tests. The
API creates identity and tenant repositories only when JWT authentication is
configured and `DATABASE_URL` is present. The protected policy read routes
reuse the transaction-authorized policy-management service and PostgreSQL
repository; mutation APIs are not connected.

## Initial request flow

1. A browser requests the Next.js web application, which renders the basic
   AgentTrust shell.
2. Any reachable API client can request public `GET /health`; it indicates
   only that the API process responds.
3. If an external OIDC issuer is configured, a caller may request
   `GET /v1/me` with a signed `at+jwt` API access token. Fastify verifies the
   token, resolves the exact issuer/subject mapping, and returns only the
   internal identity and active database memberships.
4. If authentication is configured, callers may use tenant and membership
   routes; the repository authorizes them using current database membership.
   When authentication or persistence is unavailable, protected operations
   fail closed. No token or caller-supplied membership claim grants access.

No browser-to-API integration is required for the web shell at this stage.

## Boundaries and extension points

Application-specific routes and runtime behavior belong in their respective
`apps/` workspace. Reusable, non-domain-specific request and response schemas
belong in `packages/contracts`. API environment values are parsed centrally;
request validation should use shared Zod schemas and must not echo submitted
values in errors or logs.

### Security trust boundaries

The browser-to-web, API-caller-to-`/health`, authenticated identity and
tenant/membership API paths exist; the frontend does not currently call the
API. The API identity repository validates memberships when configured.
Protected policy read routes call policy service operations with
transaction-bound membership authorization. There is no agent-to-platform,
agent-to-tool, policy-to-executor, approval-to-action, or control-plane-to-SDK
boundary because those capabilities are not implemented.
CI builds and validates source but does not deploy.

Future integrations must treat each such connection as an explicit trust
boundary: authenticate identities, validate inputs and provenance, authorize
tenant/resource/action on the server, constrain credentials and egress, and
define timeout/failure behavior. A policy decision alone is not enforcement:
the supported action must pass through a tested executor boundary. The
[security threat model](../security/threat-model.md) distinguishes current,
intended, and integration-conditional paths; proposed controls are not current
capabilities.

## Quality and delivery

Strict TypeScript settings, ESLint, Prettier, Vitest, and Playwright's browser
test configuration form the initial quality toolchain. GitHub Actions validates
formatting, lint, types, unit/service tests, and production builds. CI does not
deploy.
