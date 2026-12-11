# Policy PostgreSQL persistence v1

## Status and package boundary

`@agenttrust/policy-postgres` implements the `PolicyRepository` contract from
`@agenttrust/policy-management`. The policy engine remains pure, and the
management package depends only on the repository port, not PostgreSQL.
Creating a repository instance is explicit; importing the package does not
open a connection. When authentication and database configuration are
present, the API instantiates the identity, tenant, and policy repositories.
The policy service exposes protected, tenant-scoped read routes for summaries,
versions, and lifecycle events, plus policy creation with durable idempotency.
Other policy mutation routes remain unimplemented.

The adapter targets PostgreSQL 17 and Node.js 24. It uses the maintained
`pg` 8.x driver and parameterized SQL. The versioned migrations are plain SQL
with SHA-256 checksums in a small migration runner. No ORM or third-party
migration framework was added: the current schema is compact, and handwritten
SQL keeps tenant keys, RLS policies, deferred constraints, and lifecycle
triggers reviewable. The trade-off is that schema changes and SQL review remain
the responsibility of the package maintainers.

Policy-create reservation timeouts are recognized using PostgreSQL 17's
`55P03` error code and `ProcessInterrupts` source-routine diagnostic. The
classifier does not depend on localized message or severity fields and fails
closed when the routine is missing or unexpected. Integration tests assert
the engine timeout and trigger-raised diagnostic distinction on the CI
PostgreSQL 17 image. Other PostgreSQL major versions are not claimed as
supported; revalidate the routine diagnostic before any future major-version
upgrade.

## Relational schema

`0001_policy_store.sql` creates:

- **`policies`** — composite `(tenant_id, policy_id)` primary key,
  aggregate revision, creator and timestamps.
- **`policy_versions`** — composite
  `(tenant_id, policy_id, version_number)` primary key, validated definition
  as JSONB, lifecycle state/revision, actors, timestamps, reasons, and
  same-policy source/previous/superseding-version foreign keys.
- **`policy_lifecycle_events`** — event ID, tenant/policy/version, actor,
  action, timestamp, outcome, revision metadata, and bounded reason code.
- **`agenttrust_schema_migrations`** — migration name, SHA-256 checksum, and
  applied timestamp. The runner creates this tracking table transactionally.

`0002_identity_tenant_membership.sql` creates `tenants`,
`external_identities`, and `tenant_memberships`; it backfills active tenant
rows for all existing policy aggregates before adding the tenant foreign key.
`0003_membership_lock_capabilities.sql` adds the guarded `lock_marker`
columns used solely to grant the application role the PostgreSQL UPDATE
privilege required by `SELECT FOR SHARE`. The restricted role receives only
column-level UPDATE on these markers, and a trigger prevents changing them.

JSONB preserves the validated policy document without introducing a second
rule-specific relational schema. The adapter validates records with the
management Zod schema on write/read; SQL constraints additionally verify
definition tenant/policy/version identity. JSONB is not used as a substitute
for tenant keys or relational constraints.

The schema has a partial unique index for at most one `active` version per
tenant/policy. Insert triggers require new drafts to be the next version and
start at revision 1. Version deletion is blocked. Published definitions are
immutable; allowed lifecycle transitions and revision increments are checked
in triggers. Deferred constraint triggers require the corresponding successful
lifecycle event to exist at commit. Successful events have a deferred
composite foreign key to their exact policy version. Non-success
authorization-failure events may describe an attempted, nonexistent target
and therefore intentionally have no target-version FK.

## Tenant isolation

Every repository lookup, mutation, and event query binds both tenant ID and
policy ID; no repository operation looks up by policy ID alone. Composite
primary/foreign keys prevent version/source/event references from crossing
tenant/policy boundaries. The migrations enable and force PostgreSQL Row-Level
Security on policies, versions, events, external identities, tenants, and
memberships.

At the start of each repository operation, the adapter sets
`agenttrust.tenant_id` with parameterized `set_config(..., true)`. The `true`
argument makes the setting transaction-local, so it is cleared at commit or
rollback before a pooled connection can be reused. Every operation resets the
setting, and one repository transaction rejects attempts to change tenant
scope midway through its callback. The integration suite verifies RLS with a
dedicated role that is
neither superuser, table owner, nor `BYPASSRLS`, plus a same-connection
no-leakage check.

Identity lookup sets verified issuer/subject context before resolving an
internal identity, then sets the internal identity ID before reading that
identity's memberships. Policy authorization sets identity and tenant context
inside the policy repository transaction. These settings are transaction
local. This is defense in depth, not proof of production tenant isolation:
the application role can set the context, so only verified server identity
and database membership may choose the tenant. RLS protects against
accidentally unscoped SQL, not a compromised application process or database
administrator.

## Transactions, publication, and concurrency

`transact` acquires one pooled client, begins a transaction, invokes the
existing transaction-port callback, commits on success, and rolls back on any
failure. The client is always released; a client whose rollback fails is
discarded. Connection failures map to a fixed `PolicyPostgresUnavailable`
error, and known constraint/concurrency conflicts map to
`PolicyRepositoryConflict`. SQL messages, query arguments, and connection
strings are not exposed through these errors.

Every write locks the tenant-scoped policy aggregate row with `FOR UPDATE`,
checks the expected aggregate revision, performs the version operation, bumps
the aggregate revision once, and inserts lifecycle events in the same
transaction. Draft edits also require the expected draft revision. Activation
validates the target draft again, verifies the expected active version,
supersedes the old active record, activates the draft, and commits events
atomically. The partial unique index is a second guard against two active
versions. Disable updates the active version to terminal `disabled`; there is
no implicit fallback. Rollback creates the next draft version from historical
definition content.

The transaction contract plus deferred database constraints reject partial
state/event commits. Event insertion failures, stale revisions, uniqueness
conflicts, and competing updates/publications are exercised against real
PostgreSQL connections.

The policy management service invokes its authorization port inside this
transaction. The PostgreSQL transaction implementation sets internal identity
and tenant context, then selects the identity, active membership, and active
tenant `FOR SHARE`. This prevents a concurrent account, membership, role, or
tenant status change from committing until the protected operation completes.
If revocation commits first, the operation observes inactive state and denies.
The app role cannot update status or role columns. It has only column-level
UPDATE on immutable lock markers, required by PostgreSQL's row-lock privilege
check; the database trigger rejects marker changes.

## Lifecycle events and integrity limits

Lifecycle events are inserted in the state-change transaction and contain
only the lifecycle schema fields. The database prevents ordinary application
role UPDATE/DELETE through grants; triggers also reject event mutation and
deletion. Successful events are linked to the exact tenant/policy/version and
deferred checks tie a change to an event at its resulting revision.

This table is a durable lifecycle record, not a tamper-proof or comprehensive
security audit system. A privileged database administrator or owner can alter
schema objects, disable triggers, or modify stored data. Events have no
cryptographic chain/signature, external retention, export pipeline, or
independent audit service. Database backups, retention, recovery, encryption,
and production operations are not established here.

## Migrations and local testing

Migrations are ordered files named `NNNN_description.sql`. The runner takes a
PostgreSQL advisory transaction lock, creates the migration tracker if needed,
checks applied file checksums, and applies all pending migrations atomically
in one transaction. An already-applied migration with changed contents is rejected;
add a new migration rather than editing deployed history. There is no
automatic down-migration. Rollback strategy is forward corrective migrations
or a separately verified backup restore; do not run migrations against a
production/remote database as part of this phase.

Local test workflow (set disposable local credentials in the shell; do not
commit them):

```sh
export POSTGRES_PASSWORD='choose-a-local-only-password'
export MIGRATION_DATABASE_URL="postgresql://postgres:${POSTGRES_PASSWORD}@127.0.0.1:54329/agenttrust"
export DATABASE_URL='postgresql://agenttrust_app:choose-a-different-local-password@127.0.0.1:54329/agenttrust'
pnpm db:up
pnpm db:test:prepare
pnpm test:integration
pnpm db:down
```

`db:test:prepare` creates/updates the dedicated non-owner application role,
applies migrations using `MIGRATION_DATABASE_URL`, and grants only the
necessary DML privileges. The integration suite requires both URLs when
`POLICY_POSTGRES_REQUIRED=1`; normal unit runs skip it when the database is
not configured. `pnpm db:test:clean` removes the Compose-managed database
volume and is destructive to that disposable local database.

GitHub Actions runs a separate integration job with a disposable PostgreSQL
service. It does not configure deployment infrastructure.

## Pooling and configuration

`DATABASE_URL` is validated as a PostgreSQL URL. `POLICY_POSTGRES_POOL_SIZE`
defaults to 10 and is bounded from 1 to 50. Pool connection and idle timeouts
are bounded. The repository exposes `close()` for graceful pool shutdown.
`MIGRATION_DATABASE_URL` is used only by the standalone migration/setup
commands; API identity persistence uses `DATABASE_URL` only when authentication
is configured. Example URLs contain
placeholders, not credentials. The connection string is never logged.

## Remaining limitations

- JWT verification, external identity mapping, tenant membership persistence,
  and transaction-bound policy authorization foundations exist. Authenticated
  tenant creation and existing-identity membership administration routes are
  implemented; no real external identity provider is configured, and the test
  policy-authorization adapter is not production-ready.
- The database role and credential provisioning model, TLS, backups,
  retention, rotation, monitoring, and disaster recovery need production
  operational design.
- Public APIs, UI management, runtime policy loading/action enforcement,
  approval workflow, and broader audit/monitoring are not implemented.
- Passing PostgreSQL isolation tests does not establish production tenant
  isolation without a trusted identity boundary and production deployment
  controls.
