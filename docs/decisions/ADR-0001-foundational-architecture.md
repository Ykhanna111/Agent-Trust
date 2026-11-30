# ADR-0001: Foundational architecture

- **Status:** Accepted for the initial engineering foundation
- **Date:** 2026-11-30

## Context

AgentTrust needs a coherent TypeScript-first foundation for a web application,
an API service, and shared runtime-validated contracts. The repository had no
existing application implementation or framework constraint to preserve.

## Decision

- Use pnpm workspaces for the `apps/` and `packages/` boundaries.
- Use Next.js App Router and React for the web shell.
- Use Fastify for the API service.
- Use Zod for shared contracts and environment/request validation.
- Use Vitest for unit and service tests; establish Playwright configuration for
  future browser tests.
- Use strict TypeScript, ESLint, Prettier, and GitHub Actions CI.
- Defer relational persistence, migrations, deployment automation, and
  commercial infrastructure.

## Rationale

These technologies are actively maintained, work with the available Node.js 24
runtime, and provide clear application/package boundaries without introducing
microservices or paid services. Shared Zod schemas let services use the same
runtime validation and inferred TypeScript types.

## Alternatives considered

- A single application or a single framework for web and API: deferred because
  the requested frontend and service have distinct runtime needs.
- A database, ORM, or migration framework: deferred until a product data model
  and persistence requirements exist.
- A broader service architecture: rejected for this stage because there are no
  independently deployable domain services yet.

## Trade-offs and follow-up

The web and API are separate workspace applications but are not yet integrated
through a frontend API client. The shared package is built before dependent
applications and tests consume its published workspace exports. Playwright
requires a separate browser installation and is not run in initial CI.
Revisit versions and architecture as implementation requirements become
concrete; this ADR does not promise compatibility beyond the declared runtime
and locked dependencies.
