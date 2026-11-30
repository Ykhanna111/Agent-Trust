# ADR-0002: Deterministic policy evaluation v1

- **Status:** Accepted for the pure policy domain/evaluator
- **Date:** 2026-11-30

## Context

AgentTrust needs a deterministic, independently testable policy decision
foundation that does not confuse AI-generated risk advice with authorization
and does not imply runtime interception before an executor integration exists.

## Decision

- Place the engine in `packages/policy-engine`, independent of web, API,
  storage, model providers, and tool runtimes.
- Validate versioned policy documents and action requests with strict Zod
  schemas; reject unknown and malformed input.
- Use declarative exact-match selectors only. Selector values use OR,
  dimensions use AND, omitted selectors are unrestricted, and empty arrays are
  invalid. Require agent, tool, and operation restrictions on `ALLOW` rules.
- Use deny-overrides, then approval-overrides-allow, then matching allow,
  otherwise default deny. Inactive policies and tenant mismatch deny.
- Make evaluation a pure function. Report all matched IDs in sorted order and
  select the representative same-effect rule by descending priority then
  ascending ASCII rule ID.
- Return stable reason codes and bind result fields to request identity,
  tenant, agent, action digest, and policy version. Do not treat the result as
  a cryptographic capability or execution token.

## Rationale

This model is small, inspectable, testable, independent of rule ordering, and
fails closed on absent rules, invalid input, inactive policy, and tenant
mismatch. Explicit allow restrictions reduce accidental broad grants.

## Alternatives considered

- **First matching rule wins:** rejected because input ordering can silently
  change authorization.
- **Priority alone determines effect:** rejected because a high-priority allow
  must not override a deny or approval requirement.
- **Arbitrary expressions or executable policy code:** rejected for v1 because
  they add evaluation ambiguity, attack surface, and unsafe execution risk.
- **AI or risk score decides authorization:** rejected; such output may be
  evidence, but deterministic policy owns the decision.
- **Have the pure evaluator authenticate or execute:** rejected because it
  lacks trusted identity, storage, and a real action boundary.

## Trade-offs and follow-up

Exact strings require callers to agree on canonical identifiers. The opaque
action digest is not verified by this package and does not provide replay
protection. The engine does not persist immutable policy versions, enforce
approval workflows, authenticate tenants, or intercept tools. A future
integration design must specify identity binding, canonicalization, decision
freshness, atomic enforcement, failure behavior, and audit evidence before
making runtime protection claims.
