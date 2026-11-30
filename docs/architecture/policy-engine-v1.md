# Policy engine v1

## Status and boundary

`@agenttrust/policy-engine` is a pure TypeScript package in
`packages/policy-engine`. It exports strict Zod schemas, inferred types, a
safe error type, and `evaluatePolicy`. It depends only on Zod and has no
dependency on the web application, Fastify, the database, filesystem,
network, model provider, or tool runtime. The package is independently
type-checked and unit-tested.

The separate `@agenttrust/policy-management` package owns lifecycle operations.
It uses the engine's status-free `PolicyDefinitionSchema` for immutable
definition content and projects `status: "active"` only after trusted lifecycle
metadata confirms an active version. This keeps administrative state and
persistence ports out of the evaluator.

The engine computes a decision for an input policy and request. It does not
authenticate the caller, retrieve or persist policies, verify the adapter's
identity, execute tools, intercept actions, issue approvals, or write audit
events. The current Fastify API does not expose it, and the frontend does not
call it.

**An evaluation result is not itself an execution authorization token or
cryptographic capability.** `actionDigest` is an opaque string copied from the
input, not a verified hash, signature, nonce, or replay defense. A future
trusted integration must build a canonical action representation, calculate
and authenticate the digest, bind the decision to the exact action and policy
version, and enforce it at the real execution boundary. No runtime enforcement
claim follows from this package.

## Public package exports

Import from `@agenttrust/policy-engine`:

- `PolicyDocumentSchema`, `PolicyRuleSchema`, `PolicySelectorsSchema`,
  `AgentActionRequestSchema`, and decision schemas.
- Inferred `PolicyDocument`, `PolicyRule`, `PolicySelectors`,
  `AgentActionRequest`, `PolicyDecision`, and related enum types.
- `evaluatePolicy(policyInput, requestInput)`.
- `PolicyEvaluationError`, whose stable `code` is `INVALID_POLICY` or
  `INVALID_REQUEST`; its message never includes rejected input.

Both policy and request accept `unknown` at the evaluator boundary so runtime
validation always occurs. Invalid input throws a safe, typed error; the
evaluator does not partially evaluate, coerce unknown fields, or return an
allow-shaped fallback.

## Policy domain model

A policy document supplied to the evaluator contains:

| Field                          | Meaning                                                                           |
| ------------------------------ | --------------------------------------------------------------------------------- |
| `schemaVersion`                | Supported document format; v1 is the literal `"1"`.                               |
| `policyId`                     | Stable policy identifier.                                                         |
| `policyVersion`                | Explicit version preserved in every decision.                                     |
| `tenantId`                     | Tenant scope the policy applies to.                                               |
| `name`, optional `description` | Human-maintained policy metadata.                                                 |
| `status`                       | `draft`, `active`, or `disabled`; only `active` is evaluable for rules.           |
| `rules`                        | Complete list of declarative rules; an empty list is valid and denies by default. |

Rules contain a unique `ruleId`, `effect`, integer `priority`, and a `match`
object. Effects are `ALLOW`, `DENY`, and `REQUIRE_APPROVAL`. Priorities are
non-negative integers from 0 to 1,000,000; higher numbers are considered more
relevant only when choosing which same-effect rule to report. Priority never
changes effect precedence.

The schema rejects unknown fields, unsupported schema versions, malformed
identifiers, invalid priorities, empty selector arrays, duplicate rule IDs,
and any `ALLOW` rule missing one or more of `agentIds`, `toolNames`, or
`operations`. Each selector list is limited to 256 values and each policy to
1,000 rules to bound evaluation work. No expression language, executable code,
wildcard syntax, or implicit allow default is supported.

Policy management stores the fields other than `status` as the immutable
definition. Lifecycle state (`draft`, `active`, `superseded`, or `disabled`),
actors, timestamps, revision, and transition reasons are separate metadata.
Only active metadata can produce the evaluator document; retrieval does not
decide whether any particular action is allowed.

## Action request

An evaluation request requires `requestId`, `tenantId`, `agentId`, `toolName`,
`operation`, `environment`, and an opaque `actionDigest`. Optional `resource`
information has optional `type` and `id` attributes. Unknown fields are
rejected. The core request deliberately has no fields for prompt text, raw
arguments, credentials, tokens, or tool output.

The adapter that later constructs a request is responsible for a canonical
representation and digest. The engine cannot determine if the caller supplied
a truthful digest or whether the eventual action is the same action.

## Selector semantics

Supported selectors are `agentIds`, `toolNames`, `operations`,
`resourceTypes`, `resourceIds`, and `environments`.

- Values within one selector use **OR** matching.
- Different specified selector dimensions use **AND** matching.
- An omitted selector is unrestricted for that dimension.
- Empty selector arrays are invalid, not a way to mean unrestricted or match
  nothing.
- A constrained selector requires the request attribute to be present and
  equal one of its values. Missing resource information therefore cannot
  satisfy a constrained `resourceTypes` or `resourceIds` selector.
- All strings are exact, case-sensitive matches. No globbing, regex, prefixes,
  or normalization is performed.
- `ALLOW` rules must explicitly restrict agent identity, tool name, and
  operation; other dimensions remain optional and can add restrictions.

Example policy:

```json
{
  "schemaVersion": "1",
  "policyId": "records-policy",
  "policyVersion": "v1",
  "tenantId": "tenant-a",
  "name": "Scoped record access",
  "status": "active",
  "rules": [
    {
      "ruleId": "allow-agent-read",
      "effect": "ALLOW",
      "priority": 10,
      "match": {
        "agentIds": ["agent-a"],
        "toolNames": ["records"],
        "operations": ["read", "list"],
        "resourceTypes": ["record"],
        "environments": ["production"]
      }
    },
    {
      "ruleId": "approve-sensitive-record",
      "effect": "REQUIRE_APPROVAL",
      "priority": 20,
      "match": {
        "agentIds": ["agent-a"],
        "toolNames": ["records"],
        "operations": ["read"],
        "resourceIds": ["record-sensitive"]
      }
    }
  ]
}
```

In this example, a matching read of `record-sensitive` requires approval even
if it also matches the allow rule. The example is illustrative policy input;
it is not installed or active in a service.

Additional evaluation scenarios:

- The same request with `tenantId: "tenant-b"` returns `DENY` with
  `POLICY_TENANT_MISMATCH`, regardless of matching rules.
- Setting `status` to `draft` or `disabled` returns `DENY` with
  `POLICY_NOT_ACTIVE`.
- A production read of another `record` by `agent-a` matches the allow rule.
- A request with an absent resource cannot match a rule constrained to
  `resourceTypes: ["record"]`.
- A request that matches no rule returns `DENY` with
  `NO_ALLOW_RULE_MATCHED`.
- An invalid rule, unknown property, or missing required request field throws
  a fixed safe validation error and produces no decision.

## Evaluation algorithm

1. Validate the entire policy document. On any invalid field, throw
   `PolicyEvaluationError("INVALID_POLICY")`.
2. Validate the entire request. On any missing/malformed required field or
   unknown field, throw `PolicyEvaluationError("INVALID_REQUEST")`.
3. If policy status is not `active`, return `DENY` with
   `POLICY_NOT_ACTIVE`.
4. If policy tenant differs from request tenant, return `DENY` with
   `POLICY_TENANT_MISMATCH`.
5. Match every rule against the request using the selector semantics above.
6. If one or more `DENY` rules match, return `DENY`.
7. Otherwise, if one or more `REQUIRE_APPROVAL` rules match, return
   `REQUIRE_APPROVAL`.
8. Otherwise, if one or more `ALLOW` rules match, return `ALLOW`.
9. Otherwise, return `DENY` with `NO_ALLOW_RULE_MATCHED`.

The ordering of rules in the input has no effect. Every matching rule ID is
returned in ascending identifier order. To choose the explanatory rule among
matching rules of the winning effect, select the highest numeric priority;
break equal-priority ties by the lexicographically smallest ASCII rule ID.
This tie-break selects the representative rule only; it does not weaken deny
or approval precedence. Priority does not override the effect order above.

## Decision result

The structured result includes `effect`, `reasonCode`, `policyId`,
`policyVersion`, `requestId`, `tenantId`, `agentId`, `actionDigest`,
`matchedRuleIds`, and an `explanation` containing a stable strategy, optional
selected rule ID, and match count. It contains no request payload or policy
description.

Reason codes are `ALLOW_RULE_MATCHED`, `DENY_RULE_MATCHED`,
`APPROVAL_RULE_MATCHED`, `NO_ALLOW_RULE_MATCHED`, `POLICY_NOT_ACTIVE`, and
`POLICY_TENANT_MISMATCH`. Invalid policy/request data throws instead of
producing a decision. A future API may map these typed errors to safe client
responses, but should not return the Zod issue details or input values.

Example request and result shape:

```json
{
  "requestId": "request-001",
  "tenantId": "tenant-a",
  "agentId": "agent-a",
  "toolName": "records",
  "operation": "read",
  "resource": { "type": "record", "id": "record-42" },
  "environment": "production",
  "actionDigest": "opaque-adapter-supplied-fingerprint"
}
```

```json
{
  "effect": "ALLOW",
  "reasonCode": "ALLOW_RULE_MATCHED",
  "policyId": "records-policy",
  "policyVersion": "v1",
  "requestId": "request-001",
  "tenantId": "tenant-a",
  "agentId": "agent-a",
  "actionDigest": "opaque-adapter-supplied-fingerprint",
  "matchedRuleIds": ["allow-agent-read"],
  "explanation": {
    "strategy": "ALLOW_RULE",
    "selectedRuleId": "allow-agent-read",
    "matchedRuleCount": 1
  }
}
```

The example result is an illustrative schema, not a signed token or permission
to execute an action.

## Security boundaries and limitations

- The evaluator is pure with respect to external state: no network, storage,
  clock, randomness, environment, logging, AI, or execution calls occur.
- Tenant equality is checked inside the evaluator but does not authenticate
  either tenant ID or prove membership. A future API must derive trusted tenant
  context from an authenticated principal.
- Active status is supplied by the caller; this package has no trusted policy
  store. The separate lifecycle and PostgreSQL packages provide version
  activation and durable retrieval, but no policy signature or independent
  approval workflow exists. A consumer must use trusted server-derived tenant
  context when obtaining the management projection.
- The engine does not combine policy with identity authentication, grants,
  credentials, approvals, or agent provenance.
- An approval decision does not itself collect or validate a human approval.
- Exact string matching is intentional; callers must use one canonical
  representation consistently.
- Action digest format, computation, collision resistance, request nonce,
  replay protection, decision expiry, signature, and action-to-execution
  binding belong to a future trusted integration contract.
- This package does not execute, intercept, or prevent any tool operation.
  Direct/out-of-band actions remain outside its scope.

## Future integration requirements

Before any integration claims runtime protection, it must authenticate the
caller, derive tenant context from trusted identity, load an authorized active
policy version, canonicalize and digest the exact proposed action, evaluate
using this package or equivalent reviewed semantics, bind the result to
principal/tenant/action/policy version with freshness and replay protections,
and enforce at the side-effect boundary. Missing, invalid, stale, or
unavailable decisions must fail closed for protected actions. Approval must be
separately authenticated and action-bound. Decision and enforcement outcomes
must later be auditable without storing secrets or raw payloads by default.
Tests must prove bypass, mutation, replay, race, tenant mismatch, and dependency
failure cannot cause protected execution.
