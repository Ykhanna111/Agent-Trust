# Policy lifecycle v1

## Status and package boundary

`@agenttrust/policy-management` is a separate domain package that depends on
`@agenttrust/policy-engine`. The engine remains pure: it validates a policy
document and deterministically evaluates an action request. Management owns
draft editing, version lifecycle, authorization calls, repository commands,
and lifecycle event generation. There is no dependency from the evaluator
back to management and no circular workspace dependency.

The package defines the repository and authorization ports. The serialized
in-memory adapter remains for fast tests, and `@agenttrust/policy-postgres`
provides a durable PostgreSQL repository. Phase 1.4 adds verified-token
identity resolution and database-backed policy membership authorization.
Phase 1.5 adds authenticated tenant creation and existing-identity membership
administration routes. Phase 1.6 adds protected policy collection, summary,
version, and lifecycle-event read routes. Policy mutation routes, an
independent approval workflow, and runtime action enforcement do not exist.
No external provider is configured.

## Definition and lifecycle metadata

Each stored version is a pair:

- **Definition:** the validated `PolicyDefinitionSchema` fields: schema
  version, policy ID, string policy version, tenant ID, name, optional
  description, and declarative rules. A definition is copied forward to a new
  version and is not modified after publication.
- **Lifecycle metadata:** state, monotonically increasing numeric version,
  per-version revision, creator and last modifier actor IDs, timestamps,
  optional publication/supersession/disable reasons, previous/superseding
  version references, and a source version for derived drafts.

The definition has no `status` field. `getActivePolicyForEvaluation` checks
tenant, policy identity, version identity, and lifecycle state, then creates a
strict evaluator document with `status: "active"`. It fails if no active
version is selected. This projection is retrieval, not action authorization;
the evaluator must still evaluate each action. Its decision is not an
execution token or capability.

A content digest or signature is not stored. Published content immutability is
enforced by the PostgreSQL adapter's lifecycle triggers and tested against a
real database; this is not cryptographic integrity protection against
privileged database administrators.

## State machine

Permitted transitions:

```text
new -> draft
draft -> draft       (revisioned edit)
draft -> active      (validated publication)
active -> superseded (atomic replacement by a new active version)
active -> disabled   (explicit authorized disable)
superseded -> [terminal]
disabled -> [terminal]
```

Only one version per tenant and policy may be active. A superseded or disabled
version is terminal and cannot be reactivated. To return to an earlier
definition, rollback copies it into a new draft with the next version number;
that draft follows normal validation and publication.

## Operations and concurrency

- **Create:** a trusted `PolicyIdProvider` supplies the ID; tenant is taken
  from actor context. Complete definition validation occurs before version 1
  is stored as a draft. Creation never activates.
- **Update draft:** the caller supplies the expected version revision and
  aggregate revision. Only draft content can be edited. The complete resulting
  definition is validated and its policy, tenant, and version identity cannot
  change. Successful updates increment both revisions.
- **New version:** copy an existing definition into a draft with a strictly
  increasing version number. The repository checks the expected aggregate
  revision and next sequence number.
- **Validate:** strict Zod validation rejects unknown fields, malformed rules,
  duplicate rule IDs, and `ALLOW` rules that omit agent, tool, or operation
  restrictions. Validation confirms schema/domain correctness; it is not
  evidence that an agent is safe.
- **Publish:** requires `policy:publish`, a matching tenant, draft revision,
  aggregate revision, and successful full validation. In one repository
  transaction the draft becomes active, any prior active version becomes
  superseded, and publication/activation/supersession events are persisted.
  Repository compare-and-swap and the single-active invariant are mandatory.
- **Disable:** requires `policy:disable`, expected active version/revision,
  aggregate revision, and a reason. The active selection is removed while all
  history remains. No permissive fallback is selected.
- **Rollback:** requires `policy:rollback` and an eligible superseded or
  disabled source version. It creates a new draft and records the source
  version; it does not reactivate or mutate history.

Repository conflicts are represented by `PolicyRepositoryConflict`. The
PostgreSQL adapter implements aggregate row locking and revision checks,
database-enforced monotonic allocation, and a partial unique index for the
one-active-version invariant.

## Authorization and tenant boundary

Every service operation receives a `PolicyActorContext` and checks a
`PolicyAuthorizationPort` for a distinct permission: `policy:create`,
`policy:read`, `policy:edit`, `policy:publish`, `policy:disable`, or
`policy:rollback`. The service derives repository tenant scope from the actor
context; tenant IDs embedded in policy content are checked against this scope.
Missing or cross-tenant records return the same not-found error.

The API constructs policy actor contexts only from an internally resolved
principal after cryptographic JWT verification. The production
`MembershipPolicyAuthorization` adapter reads the current tenant role from
PostgreSQL and applies a fixed role/permission mapping. The caller-selected
tenant remains untrusted until this database check succeeds. The test-only
permission adapter remains for fast domain tests and is not production
authorization.

## Repository transaction contract

`PolicyRepository.transact` passes a transaction-scoped repository port. The
in-memory adapter serializes transactions and uses a cloned working state for
fast tests. The PostgreSQL adapter begins/commits/rolls back real database
transactions, locks aggregate rows, checks expected revisions, and couples
event persistence to mutations. Authorization runs through a narrow
transaction-scoped capability before protected reads or writes; it locks the
identity, membership, and tenant rows in that same transaction as the policy
mutation. Deferred database triggers reject committed version changes without
matching success events. See
[policy-postgres-v1](policy-postgres-v1.md) and
[identity-tenant-authorization-v1](identity-tenant-authorization-v1.md) for
schema, migration, and RLS details. The in-memory adapter is not durable;
PostgreSQL persistence is durable but does not constitute a complete
production deployment.

## Lifecycle events

Events contain a generated event ID, tenant/policy/version, actor ID, action,
timestamp, outcome, optional revision/related-version metadata, and a bounded
reason code. Events cover create, draft modification, version creation,
publication, activation, supersession, disable, rollback draft creation, and
authorization failure. They deliberately exclude policy payloads, credentials,
tokens, prompts, and tool arguments.

Lifecycle events are durably stored with the corresponding PostgreSQL
transaction, and integration tests verify event-write failures roll back
state. The table is append-only for the application role and successful
events are linked to the exact version, but privileged database operators
can alter the database or disable protections. Events have no cryptographic
integrity chain and are not exported to a production audit system. This is not
completion of the platform audit/monitoring capability.

## Security limitations and future integration

- JWT verification and database-backed policy authorization foundations exist;
  no real external identity provider is configured. Protected read-only policy
  routes are implemented; policy mutation operations are not exposed as API
  routes.
- No membership onboarding/provisioning API, MFA/step-up, comprehensive
  session lifecycle, or independent approval workflow exists.
- There is no cryptographic content digest, independent reviewer/approval
  workflow, or comprehensive production audit store.
- No public API exposes lifecycle mutation methods, and no UI edits policies.
- No runtime agent/tool operation loads or evaluates these policies.
- A missing active policy raises an explicit error. A future protected
  operation must fail closed rather than substitute an older or permissive
  policy.
- A successfully retrieved active policy is not proof that an action is
  allowed. The evaluator's decision is not cryptographic authority and does
  not enforce execution.

Future API work must derive tenant context from authenticated server-side
identity and provide production policy authorization. Database operations,
durable lifecycle events, and integration tests now exist, but tenant
isolation remains dependent on the trusted identity boundary and deployment
role configuration. Runtime integration remains separate and must enforce the
evaluated decision at the actual side-effect boundary.
