# Phase 1 blocker resolution and product-owner decision packet

**Status:** Product-owner decisions recorded; remaining operational and
specialist sign-offs identified separately below.
**Approval authority/date:** Product-owner decisions explicitly submitted in
this conversation on 2026-12-05.

**Current release boundary:** Phase 1 is not complete. Tenant self-service
creation is hard-disabled in the API and must remain disabled until admission
controls are implemented and independently verified. The Task 06.4
policy-create route and durable idempotency are implemented and recorded as
Accept with Follow-up; Task 06.5 is the final Phase 1.6 integration and
acceptance task. The approved ADR decisions below authorize architecture
boundaries only; they do not authorize production deployment, tenant
self-service activation, or runtime agent enforcement.

The [master tracker](phase-tracker.md) is authoritative for implementation
status. The [Phase 1 plan](phase-1-security-core-plan.md) contains the detailed
acceptance plan and current P0 evidence checkpoint.

## Product-owner decisions recorded — 2026-12-05

The following decisions are approved and recorded in the corresponding ADRs,
security requirements, Phase 1 plan, and master tracker:

1. ADR-0005 accepts the disabled-by-default tenant-creation architecture only.
   The route remains hard-disabled. No missing configuration,
   authentication fallback, or caller field enables it. Eligibility must use
   authenticated, auditable server authority; durable budgets are required;
   failures close. No numerical quota or proxy trust is invented. Tenant-create
   idempotency is excluded from ADR-0006's initial scope.
2. ADR-0006 accepts policy-create-only idempotency architecture. Tenant-create
   idempotency is deferred. Canonical validated content and versioned
   HMAC-SHA-256 are required; missing keys fail closed; replay requires fresh
   authentication/current authorization; bounded configurable waiting returns
   an explicit in-progress conflict. The numerical timeout remains deferred
   until load testing; two seconds is not a fixed approved value.
3. SEC-AGENT-003 remains P0 and is formally split: Phase 1.7 delivers the
   authenticated grant foundation; Phase 2 delivers genuine execution-boundary
   enforcement and its tests. No agent execution capability may be advertised
   or enabled before Phase 2 acceptance.
4. SEC-PLAT-001 retains all P0 controls and its account-scoped production
   exposure gate: live IdP integration, session lifecycle/expiry/revocation,
   designated-action MFA/step-up, and their accepted tests remain required.
5. SEC-PLAT-010 remains assigned to Phase 10, with minimum
   resource-consumption controls required and accepted before Phase 7
   commercial release. Tenant hard-disable does not satisfy this requirement.
6. SEC-TEST-001 retains both mappings: Phase 1.4 for identity, membership,
   authorization and current protected APIs; Phase 6 for future console/SaaS
   surfaces and their authorization/isolation tests.

These decisions do not declare Phase 1 complete or satisfy any unimplemented
control.

## Remaining decisions and specialist sign-offs

- ADR-0005: numeric quota/window, historical usage reconciliation,
  administrator workflow, rollout cohort, named operational ownership, and
  trusted proxy topology remain unresolved. Self-service stays disabled.
- ADR-0006: proposed retention/replay defaults are not separately approved
  operating policies. Exact database role grants require database/platform
  review. Secret custody, rotation, backup/recovery, and capacity require
  security/operations review. The configurable bounded timeout must be selected
  after load testing. Implementation and independent audit remain outstanding.
- SEC-PLAT-001: supported IdP/product choices, provider credentials/config,
  session policy, revocation bound, MFA/step-up policy, and tests remain to be
  implemented and accepted; production exposure stays blocked.
- Phase 1 exit: the grant foundation, remaining P0 evidence, integration
  tests, and independent reviews remain incomplete.

## ADR-0005 decision packet — tenant creation admission

ADR-0005 is **Accepted for the disabled-by-default architecture only**. The API currently authenticates `POST
/v1/tenants` and returns `403 TENANT_CREATION_DISABLED`; this is a hard
application boundary, not a quota, eligibility policy, admission service, or
general API rate limiter. No configuration enables the route.

### Decisions and recommendations

**Approved architecture boundaries (product owner, 2026-12-05):** keep
self-service disabled by default and retain the current hard-disabled route
until approved admission controls are implemented and independently verified.
No missing configuration, authentication fallback, or caller-supplied field
may enable tenant creation. Future eligibility requires authenticated,
auditable server-side authority and durable quotas. Eligibility, quotas,
recovery/backfill, operations, and rollout fail closed. No numerical quota is
selected; forwarded IP headers are untrusted absent an explicitly reviewed
proxy boundary. Tenant-create idempotency is excluded from ADR-0006's initial
scope.

#### 1. Eligibility authority

- **Current proposed behavior:** A dedicated tenant-creation authorizer
  evaluates the verified internal identity. Existing-tenant membership roles,
  JWT role claims, caller-supplied identity values, and tenant membership
  permissions do not authorize platform tenant creation.
- **Alternatives:** (a) explicitly approved identity/issuer allowlist; (b) a
  durable, operator-managed eligibility record; (c) any active verified
  identity; or (d) operator-only provisioning.
- **Security implications:** Option (c) allows identity farming and unbounded
  creation. An allowlist or durable record is only safe if its changes are
  authenticated, auditable, current, and checked under a transaction/locking
  boundary. Operator-only is not an implemented workflow.
- **Operational implications:** The repository currently has no tenant
  creation administrator workflow or eligibility source. Manual changes
  without a controlled process create drift and emergency access risks.
- **Recommended default:** Keep self-service disabled. If enabled later,
  prefer an explicit server-side eligibility source administered through a
  separately authenticated, audited operator process; none is currently
  available.
- **Required configuration:** Explicit disabled-by-default mode; a configured
  authorizer and its authoritative data source; named policy owner; protected
  change path; issuer/identity mapping; and startup validation. No absent
  setting may enable creation.
- **Failure behavior:** Missing, invalid, stale, or unavailable eligibility
  data denies creation. If the store is unavailable, return a sanitized 503;
  never fall back to “any authenticated identity.”
- **Tests required:** Missing/partial configuration; ineligible and eligible
  identities; identity changes/revocation racing with create; forged identity,
  tenant, role, and forwarded-header values; eligibility-store outage; and
  audit/change authorization.
- **Acceptance criteria:** The authorizer receives only the verified internal
  identity and a narrow transaction capability; current eligibility is
  rechecked in the tenant-creation transaction; no client-controlled field
  grants eligibility; every error path creates no tenant, owner membership,
  event, or admission record.

#### 2. Quota, rate, and window

- **Current proposed behavior:** A durable per-identity budget is required
  before self-service is enabled. ADR-0005 selects no quota amount or period.
- **Alternatives:** Per-identity fixed window; rolling window; lifetime cap;
  combined per-identity and per-network limits; or no self-service. In-process
  counters and IP-only controls are not safe substitutes for shared durable
  state.
- **Security implications:** A budget bounds one identity but cannot prevent
  identity farming. A network limit introduces trusted-proxy requirements.
  Windows and counters must not reset or be consumed inconsistently across
  replicas.
- **Operational implications:** Values affect legitimate onboarding, support
  load, capacity, and storage. No business volume baseline or quota owner is
  recorded.
- **Recommended default:** Keep disabled until the product owner selects an
  explicit per-identity cap and window based on expected onboarding volume and
  abuse analysis. Candidate control: a durable rolling-window count, with a
  separately approved burst bound if needed. Do not invent a numeric default.
  Treat client/network rate limiting as an additional deployment decision,
  not a replacement.
- **Required configuration:** Approved integer limit, window duration,
  identity scope, reset semantics, time source, update authority, and any
  explicitly trusted proxy topology. Reject nonpositive, missing, or malformed
  values when enablement is requested.
- **Failure behavior:** Atomic database consumption and tenant writes either
  commit together or roll back. Budget exhaustion returns the approved stable
  limit response (proposed `429 TENANT_CREATION_LIMIT_REACHED`); store failure
  returns 503; neither may create a tenant.
- **Tests required:** Exact limit boundary; just-below/above; window rollover;
  simultaneous attempts on separate connections; multiple application
  instances; transaction rollback; unavailable database; spoofed forwarding
  headers; and unchanged behavior when the feature is disabled.
- **Acceptance criteria:** PostgreSQL is the shared source of truth; concurrent
  requests cannot exceed the approved budget; counts and tenant/member/event
  writes share a transaction; no request-controlled IP or identity value is
  authoritative; the disabled configuration always denies creation.

#### 3. Configuration ownership and change control

- **Current proposed behavior:** Enabling requires valid authorizer, durable
  admission store, and approved policy values. Missing/malformed settings must
  not enable self-service.
- **Alternatives:** Platform operator configuration; a centrally managed
  policy service; or remain disabled. Runtime toggles without validation are
  not recommended.
- **Security implications:** A broad config principal or accidental default
  can open an unauthenticated-by-policy creation path. Configuration changes
  need accountability and rollback.
- **Operational implications:** Startup validation is simple but may require
  coordinated rollout. Runtime changes need propagation, observability, and
  consistency guarantees.
- **Recommended default:** Platform operations owns deployment of validated
  settings; product/security jointly approve eligibility and numeric limits.
  Keep the feature off unless all required settings and dependencies are
  present. The project must name the accountable role before implementation.
- **Required configuration:** Explicit enablement, eligibility source,
  approved limits/window, and database dependency. Any future proxy settings
  must state exact trusted hops/CIDRs and cannot be inferred from forwarded
  request headers.
- **Failure behavior:** Invalid enablement configuration should fail startup
  or leave only tenant creation closed with a safe 503; it must never use
  unlimited defaults.
- **Tests required:** Each variable absent/partial/malformed, secret/config
  redaction, restart with invalid config, all replicas using consistent
  config, and explicit disabled-mode API behavior.
- **Acceptance criteria:** Configuration review identifies owners, protected
  change path, deployment rollback, and evidence that every serving instance
  is configured consistently before enablement.

#### 4. Recovery, existing tenants, and administrative exceptions

- **Current proposed behavior:** Any future tenant admission implementation
  must make tenant creation, initial owner membership, lifecycle event, and
  budget consumption atomic. Tenant-create idempotency is excluded from
  ADR-0006's approved initial scope. ADR-0005 requires a reviewed
  backfill/initialization strategy for historical tenants.
- **Alternatives:** Count historical `TENANT_CREATED` events; initialize
  usage to zero; apply a conservative/manual review; or prohibit enablement
  until historical usage is reconciled.
- **Security implications:** Zeroing historical usage may grant previously
  active identities a fresh unbounded allowance. Event history may not encode
  all legacy/operator creation paths. Manual exceptions can become bypasses.
- **Operational implications:** Backfill requires audit completeness and
  repeat-safe migration procedures. Recovery and appeals need a clear owner.
- **Recommended default:** Do not enable until historical usage coverage is
  reconciled. If event history is demonstrably complete, seed from it;
  otherwise require explicit operator review and record the chosen conservative
  baseline. Do not create an undocumented override path.
- **Required configuration/process:** Backfill source and cutoff, treatment
  for legacy/operator-created tenants, recovery authority, exception reason,
  expiry, and auditable workflow.
- **Failure behavior:** Backfill inconsistency or missing history leaves the
  route disabled. Failed transactions roll back budget usage and all tenant
  writes. No hidden counter reset or manual SQL override is part of the API.
- **Tests required:** Idempotent backfill, incomplete/corrupt history,
  rollback, quota exhaustion/recovery, authorized exception audit, and
  no-counter-drift under concurrent create.
- **Acceptance criteria:** Re-running migration/backfill does not duplicate
  usage; every exception is attributable and bounded; no create succeeds when
  quota state cannot be trusted.

#### 5. Rollout, proxy boundary, and response contract

- **Current approved boundary:** Disabled by default; no caller-supplied
  address or forwarded header is trusted. Future response mapping proposed
  (not approved) is
  disabled/ineligible `403`, exhausted `429`, guard/store unavailable `503`,
  and transaction-time inactive identity `401` (subject to existing
  non-enumeration policy).
- **Alternatives:** Continue hard-disabled; enable for a controlled,
  explicitly eligible cohort; or enable broadly after canary. IP limiting may
  be omitted or separately added only with a reviewed proxy trust boundary.
- **Security implications:** Any mixed rollout in which some writers bypass
  the guard defeats the control. Trusted-proxy mistakes permit spoofing.
  Distinct response codes can disclose policy details if not scoped carefully.
- **Operational implications:** Canarying needs per-instance config
  coordination, metrics, and an immediate disable path. No operational
  provisioning workflow currently exists.
- **Recommended default:** Keep the existing hard-disable. Once all required
  decisions and tests pass, schema/config first, then a controlled cohort,
  then broader enablement only after review. Do not add IP-based controls
  without explicit proxy topology approval.
- **Required configuration:** Feature disabled default, explicit allow
  cohort/authorizer, durable limiter, validated database role, migration
  version, response mapping, metrics/alerts, and rollback switch that closes
  creation.
- **Failure behavior:** No guard/database/config failure can return success or
  degrade to authentication-only creation. Preserve current `403
TENANT_CREATION_DISABLED` while disabled.
- **Tests required:** Disabled with and without auth/repository; enabled but
  missing any prerequisite; untrusted forwarded headers; denied/limit/unavailable
  response canaries; mixed-version rollout prevention; and rollback-to-disabled.
- **Acceptance criteria:** Release checklist verifies each serving instance
  enforces one approved policy, external proxy assumptions are tested, and
  operational monitors/rollback are ready before the route is enabled.

## ADR-0006 decision packet — durable idempotency

ADR-0006 is **Accepted for policy-create-only architecture and scope** by
product-owner decision dated 2026-12-05. Task 06.2 is independently
**ACCEPTED WITH FOLLOW-UP**. Detailed implementation and operational
sign-offs remain pending. Tenant-create
idempotency is excluded from the initial scope. The policy-create-only
idempotency table, migration, reservation, mutation route, and durable replay
behavior are implemented and accepted with follow-up.

### Decisions and recommendations

**Approved architecture (product owner, 2026-12-05):** policy creation only;
validated canonical request content with versioned HMAC-SHA-256; missing
current or historical keys fail closed; replay requires fresh authentication
and current authorization; bounded configurable lock waiting with an explicit
in-progress conflict response; operation-specific PostgreSQL records, RLS,
and least-privilege access. Never persist raw idempotency keys, request
bodies, or cryptographic secrets. No fixed wait duration is approved.

#### 1. Initial operation scope

- **Current approved behavior:** Policy creation only. Tenant-create
  idempotency is deferred and excluded from this implementation.
- **Alternatives for a future decision:** Add tenant-create idempotency only
  through a separate product-owner decision and ADR update after admission
  controls are approved; or continue to exclude it.
- **Security/operational implications:** Tenant creation is hard-disabled.
  Adding its idempotency must not enable the route or substitute for ADR-0005
  admission controls.
- **Approved default:** Implement policy-create idempotency only; no
  tenant-create persistence or route integration under this scope.
- **Configuration/failure:** Policy-create needs the complete HMAC ring and
  PostgreSQL transaction interface before serving; otherwise fail closed.
- **Tests/acceptance:** Demonstrate policy-create only, no tenant-create
  bypass, and no success if the key ring, schema, or transaction interface is
  unavailable. Tenant-create idempotency remains excluded.

#### 2. Retention and expiry

- **Current proposal:** Minimal successful outcome/tombstone retained for the
  resource lifetime; no automatic cleanup initially.
- **Alternatives:** Finite retention; permanent outcome; or finite replay
  retention plus a longer-lived fingerprint tombstone.
- **Security implications:** Expiry can permit the same key to create a
  duplicate after an uncertain commit. Permanent storage preserves
  deduplication but expands retained metadata and key-retention obligations.
- **Operational implications:** Permanent rows grow with successful creates;
  finite cleanup adds locking, scheduling, and guarantee-boundary complexity.
- **Recommended default:** Retain compact records for resource lifetime with
  no automatic expiry or cleanup in the first version. This is a
  recommendation, not an approved policy.
- **Required configuration:** None for lifetime retention; for any finite
  policy, publish duration, retry horizon, tombstone behavior, cleanup owner,
  capacity and migration plan.
- **Failure behavior:** Do not delete records if expiry state is ambiguous or
  cleanup cannot safely serialize with reservations.
- **Tests required:** Resource-lifetime retention, cleanup/reservation races
  if finite retention is later approved, restart/backup restore, and key
  reuse after the documented guarantee ends.
- **Acceptance criteria:** API contract states when deduplication ends; no
  resource can be duplicated inside that guarantee; cleanup preserves
  uniqueness and does not expose a stale result.

#### 3. Replay response and resource lifetime

- **Current proposal:** First success retains normal `201 Created` body and
  `Location`; same key/same canonical command returns `200 OK`,
  `Idempotency-Replayed: true`, and a stable reference only; same key/different
  command returns `409 IDEMPOTENCY_KEY_REUSED` without a resource reference.
- **Alternatives:** Replay original response (not recommended); return
  reference-only; finite replay window; or no replay.
- **Security implications:** Replaying full snapshots can disclose stale or
  now-unauthorized data. A stable reference still requires fresh
  authentication and current authorization before disclosure.
- **Operational implications:** Client must perform an ordinary authorized
  GET for current state. Resource deletion behavior must be compatible with
  retained idempotency references.
- **Recommended default:** Adopt the reference-only replay contract already
  proposed in [idempotency-v1](../architecture/idempotency-v1.md). Retain the
  record with the resource; if resources become deletable later, define a
  tombstone/`410` contract before enabling deletion.
- **Required configuration:** None beyond the operation version and current
  authorization dependencies.
- **Failure behavior:** Recheck identity, tenant membership and required
  permission within the transaction before disclosing a reference. Return
  ordinary non-enumerating denial when inaccessible. Database/auth/HMAC
  unavailability is sanitized `503`.
- **Tests required:** First create; same-command replay; changed-command
  conflict; membership revocation/permission change before replay; deleted or
  inaccessible resource behavior; response/body canaries.
- **Acceptance criteria:** Replay never returns stored request or response
  content, and knowing a key never authenticates or authorizes a caller.

#### 4. Reservation wait and in-progress behavior

- **Current proposal:** A unique constraint serializes identical scoped keys.
  Wait for the first transaction up to a finite lock timeout; if it commits,
  replay or mismatch; if it rolls back, waiter may create; timeout returns
  `409 IDEMPOTENCY_REQUEST_IN_PROGRESS`.
- **Alternatives:** Immediate conflict; bounded wait; asynchronous polling or
  `202` (not in current proposed contract).
- **Security implications:** Application prechecks cannot prevent races.
  Unbounded waits expose pool exhaustion/DoS; misclassifying generic lock
  failures as idempotency conflict masks database faults.
- **Operational implications:** Lock wait must fit API/client/proxy timeouts
  and pool budget; no measured latency/capacity data currently selects a
  value.
- **Recommended default:** Bounded transaction-local wait, with **2 seconds
  as a candidate for load-test evaluation only**, not an approved runtime
  value. Return the proposed 409 only for the specific idempotency uniqueness
  wait timeout; unrelated DB/lock errors return 503. Do not add `Retry-After`
  unless a reliable retry interval is configured.
- **Required configuration:** One reviewed timeout shared by all writers,
  transaction timeout budget, pool capacity, and client timeout compatibility.
- **Failure behavior:** Timeout rolls back all transaction work and returns no
  resource reference; winner rollback permits waiter to reserve; generic DB
  failures fail closed.
- **Tests required:** Concurrent same/same and same/different requests,
  winner commit/rollback, exact timeout boundary, unrelated lock failure,
  connection loss, and pool behavior under contention.
- **Acceptance criteria:** At most one resource/version/event is committed
  per key scope; wait duration is bounded; only known reservation timeout maps
  to the in-progress response.

#### 5. HMAC custody, rotation, and historical key retention

- **Current proposal:** HMAC-SHA-256 of validated canonical request, with a
  versioned key ID. Missing current/referenced key never falls back. Existing
  helper rejects noncanonical digest text and compares equal-length valid
  digests in constant time.
- **Alternatives:** Secret manager/KMS-backed retrieval; deployment secret
  injection; HSM; or database-stored secret (reject).
- **Security implications:** Key loss makes historical digests unverifiable;
  key disclosure enables offline request-guess checking. Key IDs are metadata,
  never key material.
- **Operational implications:** Every serving instance must have current and
  required historical keys; rotation coordination and disaster recovery are
  required. Secret must never be in DB, logs, metrics, errors, or API output.
- **Recommended default:** Inject secrets from an approved external secret
  manager into runtime memory; retain each historical key until every
  corresponding idempotency record/guarantee is migrated or expired under an
  approved policy. No key retirement based only on age.
- **Required configuration:** Secret-manager owner, access policy, key
  generation/rotation/revocation procedure, current ID, ring distribution,
  restore procedure, and alert on unavailable referenced key.
- **Failure behavior:** Missing current key prevents new idempotent creates;
  missing historical key yields typed unavailable and no replay; no unkeyed or
  current-key fallback.
- **Tests required:** Current/historical rotation, malformed/insufficient
  secret, partial configuration, missing current/historical key, secret
  redaction, noncanonical digest values, restart and restore.
- **Acceptance criteria:** No write or replay proceeds without the exact
  digest key; rotation is compatible across all live records; secret material
  is absent from persistence and observable outputs.

#### 6. PostgreSQL schema, RLS, and role grants

- **Current approved scope:** Policy-create operation-specific records
  scoped by tenant, verified internal identity, operation and fingerprint.
  Tenant-create records are excluded from this implementation. Store
  fingerprint, request digest/key ID, resource reference and minimal
  timestamps only. Use additive migration after `0007` (currently candidate
  `0008`); never edit applied migrations.
- **Alternatives:** One shared table (not recommended due different RLS
  boundaries); operation-specific records; external cache (not selected due
  transaction boundary); or no persistence.
- **Security implications:** RLS is defense in depth, not identity proof.
  Policy records must require transaction-local tenant and verified identity;
  tenant-create has no pre-existing tenant context. Role must be non-owner,
  non-superuser, and `NOBYPASSRLS`.
- **Operational implications:** New migration/checksum, explicit grants,
  backup/recovery, query/index capacity, migration runner compatibility and
  monitoring required.
- **Approved architecture:** Operation-specific schema and repository
  transaction methods, with policy-create scope only (see decision 1).
  Candidate restricted role gets only necessary `SELECT`/`INSERT`/update or
  completion privileges; no `DELETE`, DDL, ownership, superuser or RLS bypass.
  Exact grants require DB owner review.
- **Required configuration:** Migration role separate from app role; verified
  role attributes; transaction-local trusted context; grants and RLS policies;
  migration/checksum process.
- **Failure behavior:** Missing migration/table/grant/context is a safe 503;
  no fallback to route-level create or elevated connection. Cross-tenant or
  missing-context access denies.
- **Tests required:** Fresh and upgrade migration; checksum mismatch and
  repeat run; table constraints; restricted role attributes/grants; forced
  RLS; absent/malformed/cross-tenant context; duplicate uniqueness; rollback.
- **Acceptance criteria:** Raw key/body/secret absent; schema has uniqueness,
  FK and consistency constraints; restricted app role cannot bypass RLS or
  mutate unrelated tables; same transaction contains reservation/resource/
  version/event/outcome.

#### 7. Monitoring, capacity, and recovery

- **Current proposal:** Monitor records and growth, replay/mismatch/in-progress
  rates, lock wait/timeouts, database errors, and HMAC key age without
  logging key, fingerprint, digest, body, or resource contents.
- **Alternatives:** Minimal metrics only; detailed privacy-reviewed metrics;
  automatic cleanup; or no monitoring.
- **Security implications:** High-cardinality labels can leak identifiers or
  create a cardinality DoS. Logs containing idempotency material defeat the
  storage minimization.
- **Operational implications:** Lifetime retention grows monotonically.
  Capacity thresholds, backup/restore, key availability and incident response
  require named owners.
- **Recommended default:** Low-cardinality aggregate metrics, no sensitive
  labels, alerts on DB/key failures and growth thresholds, and no automatic
  cleanup in v1.
- **Required configuration:** Capacity budget, alert thresholds, backup
  retention/recovery objectives, ownership, and runbooks.
- **Failure behavior:** Monitoring failure must not change authorization or
  create semantics; DB/key failure fails closed. Restored DB must be paired
  with keys covering all retained records.
- **Tests required:** Telemetry canaries; backup/restore with matching keys;
  data growth/threshold simulation; DB outage; secret-rotation recovery.
- **Acceptance criteria:** Operators can detect capacity/key/database
  failures without raw idempotency or request material; recovery preserves
  uniqueness and replay authorization.

## P0 dispositions

### SEC-AGENT-003 — Apply least privilege to agent capabilities

**Current state:** Phase 1 policy rules can scope evaluation, but there is no
authenticated agent-grant model, grant issuer, runtime adapter, or enforcement
at a tool/action execution boundary. An evaluation result is not a grant or
execution token.

**Minimum control, if kept in Phase 1:** Define and test grant representation
bound to authenticated agent/workload identity, issuer, tenant, audience,
explicit actions and resources, expiry/not-before, and a stable grant ID.
Unknown/unspecified actions deny. Grant issuance and revocation authority must
be server-controlled; client-provided grants are not trusted. Key/revocation
freshness and policy-version binding must be explicit.

**Runtime enforcement is a separate control:** An SDK/adapter or execution
gateway must authenticate the workload, validate the grant and expiry,
authorize the exact action/resource/tenant/audience, fail closed on missing,
invalid, stale, or unavailable decisions, and prevent direct tool execution
around the enforcement point. Test interception bypass, replay, TOCTOU,
revocation and dependency failure. Merely storing grant records or evaluating
policies does not satisfy this.

**Approved disposition (product owner, 2026-12-05):** Preserve P0 priority and
formally split the requirement. Phase 1.7 delivers the grant foundation listed
above; Phase 2 delivers genuine SDK, adapter, or execution-gateway integration
and runtime enforcement at the actual tool/action execution boundary,
including the fail-closed and bypass/replay/TOCTOU/revocation/dependency tests.
Neither deliverable is complete. A grant schema alone does not satisfy the
requirement. No agent execution capability may be advertised or enabled until
Phase 2 runtime-enforcement acceptance criteria pass.

### SEC-PLAT-001 — Authenticate users and secure sessions

**Missing controls:** A live configured identity provider; a documented
session lifecycle and expiry policy; revocation/session invalidation with
defined propagation; MFA/step-up for privileged/high-impact actions; and
tests that protected APIs reject missing, expired, revoked, wrong-audience,
malformed and insufficiently fresh sessions. Existing configured JWT
verification is only a partial foundation, not a live provider or session
service.

**Provider-neutral proposal:** Keep a provider adapter boundary that validates
signed access tokens against configured issuer, audience, allowed algorithms,
JWKS/discovery trust, time claims and token type. Map exact `(issuer, subject)`
to an internal identity. Add a server-side session/revocation state with
documented idle/absolute expiry and revocation freshness. Define an
authentication assurance/step-up contract and require fresh MFA evidence for
specified privileged operations. Never trust roles, tenant membership, or
MFA status supplied without cryptographic/provider validation. Keep provider
claims normalized behind an internal principal; do not bind business
authorization directly to provider-specific group names.

**External inputs/decisions:** Product must select supported IdP(s), account
enrollment/recovery and MFA policy, protected high-impact operations, session
idle/absolute lifetime, revocation latency, logout semantics, and required
assurance freshness. Deployment needs provider issuer/tenant, audience/client
registration, trusted discovery/JWKS endpoints and test credentials/tenant;
secrets are required only if the selected provider flow requires them.

**Approved disposition (product owner, 2026-12-05):** Retain all P0 controls
and the account-scoped production-exposure gate. Do not expose
account-scoped production APIs until live provider integration, session
lifecycle/expiry/revocation, designated-action MFA/step-up, and their tests
are accepted. Existing JWT tests are partial evidence only.

**Acceptance criteria:** End-to-end tests with a real configured test IdP or
approved provider test tenant; positive/negative token/session cases; revocation
effect within approved bound; step-up freshness on selected operations; provider
outage fails closed; no claims/credentials leak; session policy and recovery
documented and independently reviewed.

### SEC-PLAT-010 — Bound API and tenant resource consumption

**Status:** Requirement remains assigned to Phase 10. Tenant `POST /v1/tenants`
is currently hard-disabled and returns `403 TENANT_CREATION_DISABLED` after
authentication. That blocks this one creation path; it is not a durable
admission system, quota, cross-replica rate limit, or general API concurrency,
timeout, body-size, and work-budget control.

The approved Phase 7 commercial-release dependency is that minimum
resource-consumption controls be implemented and accepted before commercial
release. The wider resource-governance and scale-hardening work remains in
Phase 10. Do not count the route disable as satisfying SEC-PLAT-010. ADR-0005
is a narrower precondition for ever re-enabling self-service; its approval
does not replace Phase 10's general resource-consumption requirement.

### SEC-TEST-001 — Test authentication, authorization, and tenant isolation

Preserve both approved mappings: Phase 1.4 for identity/membership,
authorization and current protected API paths, and Phase 6 for future
console/SaaS surfaces and their authorization/isolation tests. Product-owner
approval dated 2026-12-05 confirms the dual mapping. Neither assignment claims
the full requirement complete.

| Requirement area                        | Current tests/evidence                                                                                                                                                                                                                                                                                                                  | Current gap and required continuation                                                                                                                                             |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Token verification and identity mapping | `packages/identity/src/jwt.test.ts`: signature/issuer/audience/subject/time validation; bad claims/signatures/algorithms; JWKS refresh and outage. `packages/identity/src/service.test.ts`: malformed headers, verify-before-resolve, persistence unavailable.                                                                          | No configured live provider, session lifecycle, revocation service, or MFA/step-up suite.                                                                                         |
| Role/action mapping                     | `packages/identity/src/permissions.test.ts`: complete policy permission vocabulary by role. `packages/policy-management/src/service.test.ts`: unauthorized/cross-tenant operations and distinct edit/publish/disable/rollback denials.                                                                                                  | Add full API route role/action matrix for each implemented operation; extend for every future mutation and background/export path.                                                |
| Protected API behavior                  | `apps/api/src/app.test.ts`: protected policy collection/detail/version/event routes, malformed parameters, authentication failures, generic errors and service outage.                                                                                                                                                                  | No policy mutation endpoints. After implementation add positive/negative matrix for create/edit/publish/disable/rollback, replay, and current authorization on replay.            |
| PostgreSQL tenant isolation and RLS     | `packages/policy-postgres/integration/policy-postgres.test.ts`: “enforces RLS for identities, tenants, and memberships with the app role”; “enforces database-backed roles and rejects a caller-selected foreign tenant”; “isolates tenant reads, updates, publication, disabling, and event queries”; context reset and real `/v1/me`. | Existing data paths only. Add each new table/route; include restricted role, no/malformed context, cross-tenant read/write, revoked membership and role change.                   |
| Concurrency/revocation                  | PostgreSQL integration tests: “serializes membership revocation against an authorized policy publication”; competing publication and stale aggregate tests.                                                                                                                                                                             | Extend to policy-create idempotency, concurrent same/different keys, rollback and replay authorization.                                                                           |
| Tenant provisioning                     | `apps/api/src/app.test.ts`: tenant creation disabled/auth unavailable and authenticated caller cannot bypass disabled boundary; existing PG tenant repository test remains.                                                                                                                                                             | This proves hard-disable only. If re-enabled, add admission eligibility, quota boundaries, durable races, abuse-control outage, proxy spoofing and rollback tests under ADR-0005. |
| Future Phase 6 surfaces                 | No current Phase 6 console/SaaS API is accepted as implemented.                                                                                                                                                                                                                                                                         | Preserve Phase 6 obligation: add analogous identity, action, ownership, isolation, session and revocation tests for every future endpoint/data path before exposure.              |

Previously reported test run evidence: full `pnpm test` yielded 116 passed and
22 skipped when PostgreSQL variables were absent; the separately configured
restricted-role PostgreSQL integration command yielded 22 passed. This is
evidence for the current implemented surfaces only, not a complete
SEC-TEST-001 acceptance.

## Phase 1 final exit checklist

Every item below must have a linked artifact/test result or remain explicitly
unmet with an authorized disposition. No document alone constitutes
acceptance.

### Implementation work

- [ ] Preserve accepted Phase 1.1–1.5 work and rerun their focused engine,
      lifecycle, identity, tenant, migration and API regression suites.
- [x] Task 06.2: independent re-audit completed. Strict parsing,
      canonicalization, raw-key boundary, HMAC configuration and corrected
      canonical digest encoding are resolved with 57 focused tests passed across
      four helper/API test files. Earlier PostgreSQL 17.12 Task 06.5 evidence
      of 37 integration and 165 full-suite tests passed was not rerun because
      database credentials and variables were unavailable.
      Operational and compatibility follow-ups remain open.
- [ ] Resolve the remaining partial P0 controls in the Phase 1.7 traceability
      table: SEC-PLAT-002 complete role/action coverage for current routes;
      SEC-PLAT-003 coverage for every current tenant data path; SEC-PLAT-004
      version/content integrity, independent approval and cache invalidation
      controls or an explicitly approved boundary; SEC-PLAT-007 route-level
      invalid-input and safe-error coverage; SEC-DATA-003 log/trace/response
      canaries; SEC-TEST-002 reviewed policy corpus, AI-score independence and
      sensitive-approval tests; and SEC-TEST-004 bounded parser/schema fuzzing.
- [ ] Implement and test the SEC-AGENT-003 Phase 1 grant foundation:
      authenticated workload identity; issuer/tenant/audience binding; explicit
      actions/resources; not-before/expiry; stable grant ID; server-controlled
      issuance/revocation; policy-version binding and revocation freshness;
      unknown actions deny by default.
- [ ] Preserve the SEC-AGENT-003 Phase 2 enforcement dependency and P0 priority.
      Genuine SDK/adapter/gateway enforcement at the actual execution boundary,
      direct-bypass/replay/TOCTOU/revocation/dependency tests, and fail-closed
      behavior remain Phase 2 work. No agent execution capability is advertised
      or enabled before Phase 2 acceptance.
- [ ] Keep account-scoped production API exposure blocked until SEC-PLAT-001
      live IdP, session lifecycle/expiry/revocation, designated-action
      MFA/step-up, and tests are accepted.
- [ ] For any requirement feature that does not exist in Phase 1, record the
      exact scope, owner, phase and release boundary. Do not mark the requirement
      satisfied merely because its implementation is deferred.
- [ ] Implement the approved policy-create-only ADR-0006 scope using additive
      idempotency persistence after the current migration sequence (currently
      through `0007`; verify immediately before choosing the next number).
      Preserve checksum/transaction semantics; tenant-create idempotency is
      excluded.
- [ ] Add operation-specific schema, exact unique scopes, foreign keys,
      consistency constraints, forced RLS and least-privilege app-role grants.
      Keep raw keys, request bodies, secrets and full HTTP responses out of storage.
- [ ] Implement policy-create reservation, policy aggregate/version/event and
      stable outcome atomically in the existing policy service/repository
      transaction; preserve current verified identity and membership authorization.
- [ ] Implement same-key replay authorization, key mismatch, in-progress
      timeout, missing current/historical key, DB outage and rollback behavior
      exactly as approved. Do not integrate tenant-create unless ADR-0005 and
      the operation scope explicitly authorize it.
- [ ] Complete tenant/membership API verification. Keep tenant creation
      hard-disabled under the approved ADR-0005 boundary. Do not implement or
      enable future admission until unresolved policy decisions are approved
      and the guard is independently verified.
- [ ] Implement all remaining Phase 1.6 scope only under approved contracts;
      do not implement Phase 2 runtime enforcement as a substitute for documented
      Phase 1 disposition.
- [ ] Complete Phase 1.7 integrated requirements-to-control-to-test matrix,
      risk/threat/document reconciliation, and formal exit assessment.

### Required security/product/database approvals

- [x] Record ADR-0005's approved disabled-by-default architecture boundary;
      this does not approve quota values or tenant self-service activation.
- [ ] Resolve numeric quota/window, historical usage reconciliation,
      administrator workflow, configuration/operational ownership, rollout
      cohort, and any trusted-proxy topology before implementing or enabling
      admission controls.
- [x] Record ADR-0006's approved policy-create-only architecture and scope.
- [ ] Obtain database/platform review of exact role grants and
      security/operations review of retention implementation, secret custody,
      rotation, backup/recovery, capacity, monitoring and measured timeout.
- [x] Record the approved SEC-AGENT-003 Phase 1/Phase 2 split, preserving P0
      priority and the no-agent-execution gate until Phase 2 acceptance.
- [x] Record SEC-PLAT-001 as a P0 account-scoped production-exposure gate.
- [x] Record SEC-TEST-001's Phase 1.4 and Phase 6 dual mapping; preserve future
      surface test obligations.
- [x] Retain SEC-PLAT-010 ownership in Phase 10 and add the Phase 7
      commercial-release dependency for accepted minimum resource controls.
- [ ] Name specialist and operational owners for unresolved policies,
      migrations, secrets, backups, monitoring and rollout.

### External infrastructure and operations

- [ ] Provide approved identity-provider test tenant/configuration and
      provider metadata/JWKS reachability; credentials only where the chosen flow
      requires them.
- [ ] Provide controlled session/revocation and MFA/step-up integration or an
      explicitly approved provider-neutral test implementation, plus policy
      choices for lifetime, revocation bound and assurance freshness.
- [ ] Provide isolated PostgreSQL with separate migration and restricted
      application roles; prove app role is non-owner, non-superuser and
      `NOBYPASSRLS`.
- [ ] Provide secret-manager/key-custody process, rotation/restore procedure,
      and all historical keys required by retained idempotency records.
- [ ] Define database backup/restore, record growth/capacity budgets, metrics,
      alerts and incident/runbook ownership before persistent idempotency rollout.
- [ ] If any network limiter is selected, provide reviewed trusted-proxy
      topology and tests; otherwise ignore forwarded client addresses.

### Required tests and validation

- [ ] Positive and negative tests for every documented role/action on each
      exposed policy and tenant endpoint; current authorization after revocation
      or permission changes.
- [ ] Real PostgreSQL fresh/upgrade migration, checksum mismatch/repeat,
      restricted grants, RLS, missing tenant/identity context, cross-tenant
      isolation, constraints and failure rollback.
- [ ] Real concurrent independent-connection idempotency tests: one create,
      version, lifecycle event and outcome; replay consistency; differing request
      conflict; winner rollback; timeout classification; DB outage; key rotation.
- [ ] SEC-AGENT-003 Phase 1 grant-foundation tests for authenticated workload
      identity, issuer/tenant/audience, exact actions/resources, validity
      window, server-controlled issuance/revocation, policy-version binding,
      revocation freshness, and default deny.
- [ ] SEC-AGENT-003 Phase 2 acceptance tests for actual execution-boundary
      enforcement, direct bypass, replay, TOCTOU, revocation and dependency
      failure before any agent execution capability is advertised or enabled.
- [ ] SEC-PLAT-001 live-provider/session/MFA tests, including lifecycle,
      expiry, revocation, step-up freshness, and outage fail-closed, before
      account-scoped production API exposure.
- [ ] Tenant admission exact quota/window, eligibility races, concurrency,
      backfill, rollback, proxy spoofing (if applicable), disabled mode and
      failure tests are prerequisites only for any future admission enablement;
      the current route remains hard-disabled.
- [ ] Before Phase 7 commercial release, test the accepted minimum
      resource-consumption limits and show unrelated tenants and health checks
      remain responsive. Broader SEC-PLAT-010 ownership remains Phase 10.
- [ ] Provider/session tests for missing, malformed, expired, revoked,
      wrong-audience and insufficient-assurance credentials; outage fail-closed.
- [ ] Safe error/log canaries for authorization tokens, idempotency keys,
      digests, secrets, request bodies, SQL and stack details.
- [ ] Run focused suites, PostgreSQL integration/concurrency suites, full test
      suite, API/full typecheck, lint, formatting, build, and tracked/staged diff
      checks. Report exact commands, counts and skipped tests; critical DB tests
      may not be represented solely by skipped suite output.

### Independent audit and exit approval

- [x] Independent security re-audit of Task 06.2 after its correction;
      disposition: ACCEPTED WITH FOLLOW-UP.
- [ ] Independent database/RLS/migration review of Task 06.3 and concurrent
      transaction/replay review of Task 06.4.
- [ ] Independent review of ADR-0005 admission controls before any enablement.
- [ ] Independent Phase 1.7 review of P0 traceability, test artifacts,
      unresolved exceptions, external-provider/session boundaries, and all exit
      criteria.
- [ ] Product/security owners explicitly accept or reject the Phase 1 exit
      recommendation. No P0 requirement is treated as waived without authorized,
      documented disposition.

## Recommended execution sequence after approval

1. Treat the product-owner decisions recorded on 2026-12-05 as approved
   architecture boundaries only. Keep tenant creation hard-disabled, keep
   account-scoped production exposure behind SEC-PLAT-001, and do not expose
   agent execution.
2. Obtain database/platform review of exact ADR-0006 schema/RLS/role grants;
   obtain security/operations review of retention implementation, secret
   custody/rotation/backup, capacity/monitoring and recovery. Select the
   configurable bounded wait only after load testing. Keep unresolved ADR-0005
   quotas, reconciliation, admin workflow, rollout and proxy topology open;
   none is required to maintain the current hard-disable.
3. Task 06.2 independent re-audit is complete and it is ACCEPTED WITH
   FOLLOW-UP. Preserve the open secret, database/key, backup/recovery,
   monitoring/capacity, load-tested wait and PostgreSQL diagnostic follow-ups.
4. Implement Task 06.3 additive policy-idempotency migration and repository
   transaction support; run real restricted-role PostgreSQL migration/RLS/
   constraint/rollback tests.
5. Implement Task 06.4 policy-create endpoint through the existing
   service/repository transaction. Integrate current authorization, canonical
   request digest, reservation, resource/version/event/outcome, replay and
   bounded concurrency semantics. Keep tenant-create idempotency deferred
   unless separately approved.
6. Complete Task 06.5 unit/API/PostgreSQL/concurrency tests and safe-error
   canaries. Run all required regression and build checks; account for every
   skipped test.
7. Implement and test the SEC-AGENT-003 Phase 1 grant foundation and complete
   remaining Phase 1.7 P0 evidence. Keep Phase 2 runtime enforcement as a
   distinct dependency and do not enable or advertise agent execution.
8. Complete SEC-PLAT-001 controls and tests before account-scoped production
   exposure. Implement/verify ADR-0005 admission controls only after unresolved
   operational decisions are approved; otherwise retain the hard-disable.
9. Complete Phase 1.7 integration and independent review of P0 traceability,
   tests, open gaps, external-provider/session boundaries and every exit
   criterion. Obtain the explicit Phase 1 owner decision; do not mark Phase 1
   accepted or begin Phase 2 implementation before its applicable gate.
