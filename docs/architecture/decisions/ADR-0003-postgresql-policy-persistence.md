# ADR-0003: PostgreSQL for durable policy lifecycle persistence

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

Phase 1.2 defines policy lifecycle and transaction ports but only supplies a
test-only in-memory adapter. Durable policy versions, tenant-scoped retrieval,
atomic activation, and lifecycle events need relational constraints and real
transactions. The repository uses Node.js 24 and pnpm 12.

## Decision

Use PostgreSQL 17 as the initial relational store and the maintained `pg` 8.x
Node.js driver. Implement `PolicyRepository` in `@agenttrust/policy-postgres`
using explicit parameterized SQL, composite tenant keys, forced RLS,
row-level aggregate locks, lifecycle triggers, and a partial unique active
index.

Use reviewable numbered SQL migration files and a small in-package runner
with an advisory transaction lock and checksums. Do not introduce an ORM or
separate migration dependency while the data model remains small and
PostgreSQL-specific constraints are central to review.

## Consequences

- The engine and management domain remain independent of PostgreSQL.
- The adapter can use PostgreSQL transactions, constraints, and row locks to
  uphold lifecycle/event atomicity and concurrency.
- JSONB keeps validated definitions flexible; identity and lifecycle fields
  remain relational and constrained.
- The team owns migration tooling and must review SQL/checksum changes
  carefully. Applied migrations are immutable; corrections require new
  forward migrations.
- RLS uses a transaction-local tenant setting but cannot establish trusted
  identity. The application role can set that context, and privileged database
  operators remain outside its protection.
- This decision does not establish authentication, production tenant
  authorization, deployment, backup, or runtime-enforcement capabilities.

## Alternatives considered

- **ORM:** deferred; it would add abstraction/dependency without reducing the
  need to review custom tenant RLS, triggers, deferred event constraints, and
  concurrency SQL.
- **In-memory persistence:** rejected for durable production storage, but
  retained for fast domain tests.
- **Non-relational store:** rejected for this phase because atomic state/event
  writes, composite tenant foreign keys, partial uniqueness, and lifecycle
  concurrency are core requirements.
