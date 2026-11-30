# ADR-0002: Separate policy lifecycle management from evaluation

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

`@agenttrust/policy-engine` is a pure evaluator. Policy creation, revision,
publication, activation, authorization, and event persistence are
administrative concerns and would introduce mutable state and infrastructure
dependencies if added to the evaluator.

## Decision

Implement lifecycle behavior in `@agenttrust/policy-management`, which depends
on the policy engine's status-free validated definition schema. Keep
definitions separate from mutable lifecycle metadata. Management depends on
injected authorization and transactional repository ports; the test adapter
is not a production persistence implementation. Evaluator documents are
projected from verified active lifecycle records rather than stored with a
mutable status field.

## Consequences

- Evaluation remains portable and side-effect free.
- Lifecycle invariants are testable without a database or authentication
  system.
- A future database adapter must provide atomic state/event commits, aggregate
  concurrency control, and a one-active-version constraint.
- Authentication, production authorization, durable audit, public API, and
  runtime enforcement remain explicitly unimplemented.

## Alternatives considered

- **Add lifecycle to the evaluator:** rejected because it couples pure
  decision computation to administrative mutation and persistence concerns.
- **Implement database persistence now:** rejected because Phase 1.2 requires
  the persistence contract and test adapter, not a database or migrations.
