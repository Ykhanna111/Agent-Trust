# AgentTrust security requirements

- **Version:** 0.1
- **Date:** 2026-11-30
- **Status:** Initial requirements baseline; not evidence that controls exist.

These requirements are derived from the [threat model](threat-model.md) and
apply when the named capability is introduced. **P0 is a release gate** for
any release that exposes the associated capability; it does not mean the
capability should be exposed before its P0 controls are implemented. P1 is
required before an early hosted/commercial release of the relevant surface.
P2 targets broader organizational and enterprise maturity. No P3 requirement
is assigned in this initial baseline; optional controls should be prioritized
after a concrete use case and threat review.

## Status and priority definitions

- **Not implemented:** No supporting implementation was found.
- **Partially implemented:** Some narrow behavior exists, but it does not meet
  the complete acceptance criteria.
- **Unverified:** Configuration/deployment evidence is unavailable.
- A proposed requirement or test is not a mitigation. Verification below is
  prospective until executed and recorded.

Priority meanings: **P0** security-correctness gate for a capability;
**P1** required for early hosted/commercial release; **P2** required for
broader team/business/enterprise maturity; **P3** future optional enhancement.
Phases refer to the approved roadmap. Phase assignment is a planning target,
not a claim the phase is complete.

## Security requirements

### SEC-PLAT — AgentTrust platform security

#### SEC-PLAT-001 — Authenticate users and secure sessions

- **Requirement:** Before serving account-scoped data or mutations, authenticate
  the user and bind each request to a validated session. Privileged and
  high-impact operations must require configured MFA/step-up authentication;
  sessions must be revocable and expire according to a documented policy.
- **Rationale:** Prevents session theft or unauthenticated access from becoming
  control-plane compromise.
- **Priority / module / threats:** P0; Identity and API edge;
  TM-PLAT-001/002/010.
- **Verification / acceptance:** Integration tests show protected endpoints
  reject missing, expired, revoked, malformed, and wrong-audience sessions;
  step-up-protected actions reject a session without fresh required
  authentication.
- **Phase / status:** Phase 1.4; Partially implemented (jose verifies signed
  `at+jwt` tokens for `/v1/me` and tests rejection paths. No real provider is
  configured, and the requirement's session lifecycle, MFA/step-up, and
  protected product APIs are not implemented). Product-owner decision dated
  2026-12-05 retains all P0 controls and the production-exposure gate:
  account-scoped production API exposure remains blocked until live
  identity-provider integration, session lifecycle/expiry/revocation,
  designated-action MFA/step-up, and their accepted tests are complete.
  Existing JWT verification is partial evidence only.

#### SEC-PLAT-002 — Authorize every resource and action

- **Requirement:** Enforce server-side authorization for every read, write,
  export, administrative operation, and background job using the authenticated
  principal, tenant, resource, action, and applicable grant. Never treat a
  client-supplied role, object ID, or tenant ID as authority.
- **Rationale:** Prevents horizontal and vertical access-control failures.
- **Priority / module / threats:** P0; API/control plane;
  TM-PLAT-002/003/010.
- **Verification / acceptance:** An automated authorization matrix proves
  allowed role/action pairs succeed and all ungranted, cross-resource, and
  cross-tenant pairs are denied on every endpoint and asynchronous path.
- **Phase / status:** Phase 1.4; Partially implemented for the policy domain
  (fixed database-backed role mapping and transaction-bound membership checks
  are implemented and tested; policy APIs, exports, jobs, and a complete
  resource/action matrix are not exposed).
  Phase 1.5 adds tenant/membership permissions and protected routes; full
  resource/action matrix verification remains pending.

#### SEC-PLAT-003 — Isolate tenant data paths

- **Requirement:** Derive tenant context from authenticated membership and
  enforce it consistently in database queries, object storage, search, caches,
  queues, exports, analytics, and backups. Any missing or mismatched context
  must deny the operation.
- **Rationale:** One cross-tenant defect can expose or alter multiple
  organizations' data.
- **Priority / module / threats:** P0; Data/control plane;
  TM-PLAT-003/007/008.
- **Verification / acceptance:** Two-tenant negative tests for each access
  path demonstrate that changing identifiers, headers, filters, cache keys, or
  job parameters never returns or mutates another tenant's data.
- **Phase / status:** Phase 1.4; Partially implemented for policy persistence
  and identity memberships (verified identity mapping, active membership
  checks, forced RLS, composite tenant keys, restricted-role isolation tests,
  and transaction-local context reset exist; no external provider is
  configured and other product/derived data paths are absent).

#### SEC-PLAT-004 — Preserve deterministic policy integrity

- **Requirement:** Policy evaluation must be deterministic and versioned.
  Validate policy schema and semantics before activation; bind each decision to
  an immutable policy version/hash; require independent approval for
  configured high-impact changes; support verified rollback and cache
  invalidation. AI-generated recommendations must not directly allow actions.
- **Rationale:** Policy modification is equivalent to changing security
  authorization.
- **Priority / module / threats:** P0; Policy engine;
  TM-PLAT-004, TM-AGENT-001/009/012.
- **Verification / acceptance:** Repeated evaluations of identical canonical
  inputs and policy versions produce identical results; mutation, invalid
  policy, missing approval, stale cache, and rollback tests cannot activate an
  unapproved policy or authorize from a score alone.
- **Phase / status:** Phase 1; Partially implemented in Phases 1.1–1.3 (pure
  strict evaluator, lifecycle validation/publication/rollback, PostgreSQL
  immutable-version constraints, atomic lifecycle events, real database
  concurrency tests, and Phase 1.4 transaction-bound membership authorization
  exist. Cryptographic integrity, independent approval, configured provider,
  and runtime cache invalidation do not).

#### SEC-PLAT-005 — Verify agent identity and provenance

- **Requirement:** Before identity-bound assessment or grants, bind an agent
  identity to a verified owner and versioned artifact/endpoint evidence.
  Distinguish verified facts from self-asserted claims; support key rotation,
  revocation, and stale-evidence invalidation. Display names must not confer
  authority.
- **Rationale:** Prevents lookalike or substituted agents inheriting trust.
- **Priority / module / threats:** P0; Registry/identity;
  TM-PLAT-005, TM-AGENT-006.
- **Verification / acceptance:** Registration and grant tests reject
  unverified ownership, cloned names, revoked keys, changed artifact digests,
  and expired evidence; evidence records identify source and freshness.
- **Phase / status:** Phase 3; Not implemented.

#### SEC-PLAT-006 — Scope and rotate credentials

- **Requirement:** Issue or accept only credentials with an explicit
  principal, audience, permitted action/resource, and expiry. Provide prompt
  revocation and rotation; do not place platform secrets in browser code,
  agent prompts, ordinary policy/evidence fields, or unredacted logs.
- **Rationale:** Limits impact and lifetime of credential compromise.
- **Priority / module / threats:** P0; Credential/API integration;
  TM-PLAT-006, TM-AGENT-007.
- **Verification / acceptance:** Automated tests prove expired, revoked,
  wrong-audience, wrong-scope, and wrong-tenant credentials are rejected;
  repository/build/log/prompt secret-canary checks find no unapproved secret.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-PLAT-007 — Validate API inputs and return safe errors

- **Requirement:** Validate method, content type, size, structure, and
  semantic constraints for every untrusted API input using explicit schemas.
  Reject invalid inputs with stable non-sensitive errors; do not include
  submitted values, credentials, stack traces, or internal topology in client
  responses.
- **Rationale:** Bounds parser/injection risk and prevents error-based
  disclosure.
- **Priority / module / threats:** P0; API/contracts;
  TM-PLAT-001/006/012.
- **Verification / acceptance:** Route-level tests cover malformed, oversized,
  wrong-type, unknown-field, and boundary inputs; responses contain only the
  documented error schema and no canary value or stack trace.
- **Phase / status:** Phase 1; Partially implemented (helper and generic errors
  exist; only health route is present and product-route coverage is absent).

#### SEC-PLAT-008 — Separate privileged duties

- **Requirement:** Define distinct roles for tenant administration,
  policy authoring, sensitive approval, platform support, and audit
  administration. Require independent approval for configured high-impact
  actions and prohibit a principal approving its own protected change.
- **Rationale:** Reduces insider and compromised-admin blast radius.
- **Priority / module / threats:** P1; Governance/admin;
  TM-PLAT-004/008/010.
- **Verification / acceptance:** Role-matrix tests reject incompatible role
  combinations and self-approval; periodic access review produces a dated,
  attributable result.
- **Phase / status:** Phase 8; Not implemented.

#### SEC-PLAT-009 — Protect software and release supply chain

- **Requirement:** Require reviewed changes to protected release branches,
  least-privilege CI permissions, lockfile-based dependency installation,
  dependency/advisory monitoring, and verifiable provenance for release
  artifacts. Untrusted pull-request code must not receive release secrets.
- **Rationale:** A compromised build can bypass every runtime control.
- **Priority / module / threats:** P1; Repository/CI/release;
  TM-PLAT-009.
- **Verification / acceptance:** Workflow review confirms minimum permissions
  and no release secrets in untrusted jobs; CI rejects lockfile drift and
  verifies provenance for each release artifact before publication.
- **Phase / status:** Phase 7; Partially implemented (lockfile CI and read-only
  contents permission exist; artifact signing/provenance and dependency
  monitoring are not established).

#### SEC-PLAT-010 — Bound API and tenant resource consumption

- **Requirement:** For exposed product APIs, apply documented request-size,
  concurrency, timeout, and per-principal/tenant rate or work budgets; isolate
  health/readiness probes from expensive product work.
- **Rationale:** Reduces denial of service and noisy-neighbor impact.
- **Priority / module / threats:** P1; API/operations;
  TM-PLAT-001/011, TM-AGENT-011.
- **Verification / acceptance:** Load and abuse tests demonstrate configured
  limits reject or shed excess work within the documented bounds while
  unrelated tenants and health checks remain responsive.
- **Phase / status:** Phase 10; Not implemented.
  **Release dependency:** Before Phase 7 commercial release, minimum
  resource-consumption controls must be implemented and accepted. This
  dependency does not reassign SEC-PLAT-010: the wider resource-governance,
  general API limits, and scale-hardening scope remains owned by Phase 10.
  The tenant-creation hard-disable is not a resource-consumption control and
  does not satisfy this requirement.

#### SEC-PLAT-011 — Govern enterprise identity lifecycle

- **Requirement:** If enterprise federation/provisioning is offered, map
  federated identities to tenant-scoped roles and make joiner, mover, and
  leaver changes invalidate sessions and grants within a documented bound.
- **Rationale:** Prevents stale enterprise membership from retaining access.
- **Priority / module / threats:** P2; Identity/enterprise;
  TM-PLAT-002/003/010.
- **Verification / acceptance:** Federation and provisioning integration
  tests show role changes and deprovisioning revoke active sessions/grants
  within the published service objective.
- **Phase / status:** Phase 9; Not implemented.

### SEC-AGENT — AI-agent security and protection

#### SEC-AGENT-001 — Intercept protected actions at execution

- **Requirement:** For each integration advertised as runtime protection,
  route every supported protected side effect through a tested enforcement
  point immediately before execution. Bind the decision to authenticated
  subject, tenant, action, resource, canonical parameters, and policy version.
- **Rationale:** Passive observation cannot prevent direct or alternate-path
  actions.
- **Priority / module / threats:** P0; Runtime adapter/executor;
  TM-AGENT-001/005/009.
- **Verification / acceptance:** Adapter integration tests prove all supported
  action paths—including retries and alternate call routes—require a matching
  decision and that modified parameters cannot execute under an earlier
  decision.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-AGENT-002 — Fail closed on missing or invalid decisions

- **Requirement:** A protected action must be denied if policy evaluation
  times out, is unavailable, returns malformed/unauthenticated data, or yields
  an expired, stale, or mismatched decision. Any emergency exception must be
  separately scoped, approved, time-limited, and audited; it must not be a
  silent fail-open.
- **Rationale:** Availability pressure must not bypass authorization.
- **Priority / module / threats:** P0; Policy/runtime adapter;
  TM-AGENT-001/009 and TM-PLAT-011.
- **Verification / acceptance:** Fault-injection tests for timeout, partition,
  invalid response, stale cache, and service restart show no protected side
  effect executes; emergency mode tests enforce scope, expiry, and audit.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-AGENT-003 — Apply least privilege to agent capabilities

- **Requirement:** Represent each agent grant as an authenticated,
  server-issued capability bound to workload identity, issuer, tenant,
  audience, explicit actions and resources, a validity window (not-before and
  expiry), stable grant identifier, policy version, and revocation state.
  Issuance/revocation are server-controlled; revocation freshness is explicit;
  unknown or unspecified actions deny by default. Runtime authorization must
  validate the exact action and resource at the actual execution boundary.
  Invalid, stale, expired, or unavailable authorization fails closed.
- **Rationale:** Limits consequences of prompt injection, compromise, or
  unexpected agent behavior.
- **Priority / module / threats:** P0; Policy/permissions;
  TM-AGENT-001/002/004/007.
- **Verification / acceptance:** Phase 1.7 verifies the grant foundation:
  authenticated workload identity; issuer/tenant/audience binding; explicit
  actions/resources; not-before/expiry; stable identifier; server-controlled
  issuance/revocation; policy-version binding and revocation freshness; and
  default deny for unknown actions. Phase 2 verifies genuine SDK/adapter/
  gateway integration, exact action/resource authorization at the actual
  execution boundary, fail-closed dependencies, and direct-bypass, replay,
  TOCTOU, revocation, and dependency-failure tests. A grant schema alone does
  not satisfy this requirement.
- **Phase / status:** P0; Phase 1 grant foundation and Phase 2 runtime
  enforcement (formally split by product-owner decision dated 2026-12-05);
  both deliverables remain unimplemented. No agent execution capability may
  be advertised or enabled until Phase 2 runtime-enforcement acceptance.

#### SEC-AGENT-004 — Preserve provenance and instruction/data separation

- **Requirement:** Integrations that ingest external content must label its
  source and trust level, preserve provenance through derived context, and
  prevent untrusted content from being treated as AgentTrust policy or
  authenticated control instructions.
- **Rationale:** Indirect prompt injection uses data channels to impersonate
  instructions.
- **Priority / module / threats:** P1; Runtime/context integration;
  TM-AGENT-002/008/012.
- **Verification / acceptance:** Adversarial integration tests trace source
  labels through retrieval and handoff and demonstrate that injected content
  cannot change policy or independently authorize an action.
- **Phase / status:** Phase 2; Not implemented; behavior also depends on the
  customer agent/model.

#### SEC-AGENT-005 — Constrain and verify tool integrations

- **Requirement:** Before a tool is enabled, record its owner, version,
  endpoint, declared side effects, permission scope, and credential boundary.
  Validate inputs/outputs and isolate execution from unrelated secrets and
  workloads. Treat MCP support, if added, under the same controls.
- **Rationale:** Tool definitions and responses are untrusted and may conceal
  side effects or instructions.
- **Priority / module / threats:** P1; Developer/runtime integrations;
  TM-AGENT-003/010.
- **Verification / acceptance:** Integration tests reject unapproved version
  or endpoint changes, invalid schemas, and disallowed egress; isolation tests
  prove a tool cannot read unrelated credentials or tenant data.
- **Phase / status:** Phase 2; Not implemented; MCP is conditional.

#### SEC-AGENT-006 — Scope and reauthorize delegation

- **Requirement:** Bind each delegation hop to authenticated delegator and
  delegate identities, tenant, audience, exact action/resource scope, expiry,
  and parent grant. Re-evaluate authorization at each hop; cap depth and reject
  implicit privilege inheritance.
- **Rationale:** Prevents confused-deputy behavior and privilege amplification.
- **Priority / module / threats:** P0; Permissions/delegation;
  TM-AGENT-004/006.
- **Verification / acceptance:** Tests for scope expansion, wrong tenant,
  wrong audience, expired parent, excessive depth, and revoked grant all deny
  the delegated action.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-AGENT-007 — Prevent replay and time-of-check/time-of-use

- **Requirement:** Decision and approval artifacts must have a unique
  one-time identifier, bounded expiry, audience, canonical action/parameter
  binding, tenant, and policy version. The executor must atomically consume or
  revalidate the decision at the point of effect.
- **Rationale:** An old approval is not authorization for a changed or repeated
  action.
- **Priority / module / threats:** P0; Policy protocol/executor;
  TM-AGENT-001/005/009.
- **Verification / acceptance:** Replay, duplicate, delay, concurrency,
  mutation, and clock-skew tests show each artifact authorizes at most the
  exact bound action once and within its validity interval.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-AGENT-008 — Bind runtime identity to authenticated workload

- **Requirement:** Runtime requests must authenticate the workload using a
  rotatable credential or cryptographic identity bound to the registered
  agent/version, tenant, and intended audience; display name and model output
  must never serve as identity proof.
- **Rationale:** Prevents impersonation and grant reuse by a cloned agent.
- **Priority / module / threats:** P1; Registry/runtime integration;
  TM-PLAT-005, TM-AGENT-006/010.
- **Verification / acceptance:** Integration tests reject copied names,
  revoked credentials, wrong audience/tenant, and artifact-version mismatch;
  rotation preserves only explicitly authorized identity continuity.
- **Phase / status:** Phase 3; Not implemented.

#### SEC-AGENT-009 — Require action-bound human approval where configured

- **Requirement:** For configured sensitive operations, require approval from
  an authenticated authorized human who is not the initiating principal where
  separation is configured. Bind approval to the exact action, parameters,
  target, tenant, and expiry; parameter changes invalidate approval.
- **Rationale:** Human consent must be attributable and cannot be reused for a
  materially different action.
- **Priority / module / threats:** P1; Approval workflow;
  TM-PLAT-004/010, TM-AGENT-001/005.
- **Verification / acceptance:** Tests reject unauthenticated, unauthorized,
  self-approved, expired, replayed, and parameter-mismatched approvals; valid
  approval permits only its bound action.
- **Phase / status:** Phase 4; Not implemented.

#### SEC-AGENT-010 — Interoperate with verifiable agent provenance

- **Requirement:** If cross-vendor agent identity is supported, expose
  machine-readable provenance with issuer, subject, artifact/version,
  validity, and revocation semantics; do not imply that a shared format
  guarantees the represented agent is safe.
- **Rationale:** Interoperability must preserve evidence quality and avoid
  treating portable claims as authorization.
- **Priority / module / threats:** P2; Ecosystem;
  TM-PLAT-005, TM-AGENT-006/012.
- **Verification / acceptance:** Conformance tests reject invalid issuer,
  expired/revoked claim, subject mismatch, and altered artifact binding; API
  documentation labels claims versus verified facts.
- **Phase / status:** Phase 11; Not implemented.

### SEC-DATA — Data protection and privacy

#### SEC-DATA-001 — Classify and minimize collected data

- **Requirement:** Before collecting a data field, document purpose, owner,
  classification, access roles, retention, and deletion path. Default to
  metadata-only collection; collect prompts, tool arguments, outputs, or
  personal data only for an explicit feature purpose and configured customer
  choice.
- **Rationale:** Unnecessary collection increases breach and privacy impact.
- **Priority / module / threats:** P0; All data ingestion;
  TM-PLAT-007, TM-AGENT-007/008.
- **Verification / acceptance:** A reviewed data inventory exists for each
  released field; automated fixtures show disabled payload capture retains no
  prompt/tool body and records only documented metadata.
- **Phase / status:** Phase 0; Partially implemented (no user/agent data
  collection exists; a product data inventory and collection controls do not).

#### SEC-DATA-002 — Enforce data isolation across stores and derivatives

- **Requirement:** Apply tenant access controls to primary records and all
  derived copies, including indexes, caches, logs, exports, analytics, and
  backups; do not permit global search/export without an explicitly authorized
  platform operation.
- **Rationale:** Secondary copies can bypass primary-store isolation.
- **Priority / module / threats:** P0; Data platform;
  TM-PLAT-003/007/008.
- **Verification / acceptance:** Automated tenant-isolation suite covers each
  persisted and derived data path and proves unauthorized cross-tenant reads
  and writes are denied.
- **Phase / status:** Phase 1.4; Partially implemented for policy lifecycle
  and identity membership records (tenant-scoped PostgreSQL constraints/RLS,
  verified identity context, and real restricted-role integration tests
  exist; derived stores, configured production identity, and other product
  data paths remain unimplemented).

#### SEC-DATA-003 — Prevent sensitive values in logs and client errors

- **Requirement:** Do not record credentials, tokens, full prompts, tool
  arguments/results, or personal/sensitive payloads in application logs by
  default. Redact configured sensitive headers and fields before serialization;
  client errors must not return secrets or internal exception details.
- **Rationale:** Logs and errors are common secondary disclosure paths.
- **Priority / module / threats:** P0; API/telemetry;
  TM-PLAT-006/007/008, TM-AGENT-007.
- **Verification / acceptance:** Canary values placed in headers, payloads, and
  thrown errors do not appear in captured logs, traces, or responses; approved
  fields remain queryable without body capture.
- **Phase / status:** Phase 1; Partially implemented (authorization/cookie
  header redaction and generic errors exist; payload/log coverage is not yet
  exercised across product routes).

#### SEC-DATA-004 — Encrypt sensitive data in transit and at rest

- **Requirement:** Product endpoints and service-to-service traffic carrying
  confidential/restricted data must use authenticated TLS; persistent stores,
  backups, and secret material must use approved encryption with access to
  keys separated from data access.
- **Rationale:** Limits interception and storage-media disclosure.
- **Priority / module / threats:** P1; Hosting/storage;
  TM-PLAT-003/006/007/009.
- **Verification / acceptance:** Deployment configuration and automated
  transport/storage checks demonstrate TLS enforcement, certificate
  validation, encrypted backups/stores, and restricted key access.
- **Phase / status:** Phase 7; Unverified (a policy PostgreSQL persistence
  adapter exists, but no deployment, transport encryption, storage encryption,
  backup encryption, or key-management evidence exists).

#### SEC-DATA-005 — Enforce retention and verifiable deletion

- **Requirement:** Define retention by data purpose/class and support tenant
  requests to delete or expire records from primary stores and derived
  systems, including exports and backups according to documented backup
  expiry. Preserve only narrowly justified legal/security holds with access
  and expiry controls.
- **Rationale:** Retained data increases exposure and prevents privacy
  commitments.
- **Priority / module / threats:** P1; Data lifecycle;
  TM-PLAT-007/008.
- **Verification / acceptance:** Lifecycle tests show expired/deleted records
  become inaccessible in primary, search, cache, analytics, and export paths;
  backup expiry and exceptions are documented and testable.
- **Phase / status:** Phase 6; Not implemented.

#### SEC-DATA-006 — Preserve evidence provenance and integrity

- **Requirement:** Store security evidence with source, collection time,
  subject/artifact binding, version, confidence/limitations, and integrity
  metadata. Changes create a new version; never silently overwrite original
  evidence.
- **Rationale:** Stale or altered evidence can create false security
  conclusions.
- **Priority / module / threats:** P1; Registry/assessment;
  TM-PLAT-005/008, TM-AGENT-008/012.
- **Verification / acceptance:** Evidence API tests detect content tampering,
  bind evidence to the intended artifact/version, and expose source/freshness
  and supersession in returned records.
- **Phase / status:** Phase 3; Not implemented.

#### SEC-DATA-007 — Make privacy purpose, access, and deletion transparent

- **Requirement:** Provide a data inventory and customer-facing disclosure
  before any agent/customer content is collected or sent to a provider. Record
  purpose, recipient, retention, access, and deletion controls; require
  explicit configuration/consent for optional content capture.
- **Rationale:** Supports informed data handling and limits unexpected
  secondary use.
- **Priority / module / threats:** P1; Control plane/privacy;
  TM-PLAT-007, TM-AGENT-007/010.
- **Verification / acceptance:** Release review demonstrates each collected
  field and provider transfer is disclosed with purpose/retention; optional
  capture is off until explicitly enabled and can be disabled.
- **Phase / status:** Phase 6; Not implemented.

#### SEC-DATA-008 — Support enterprise data-location commitments

- **Requirement:** If regional data residency is offered, tenant records,
  backups, logs, and provider processing must remain within the configured
  region except for explicitly disclosed and authorized transfers.
- **Rationale:** Enterprise and legal obligations may restrict data location.
- **Priority / module / threats:** P2; Enterprise data plane;
  TM-PLAT-003/007/009.
- **Verification / acceptance:** Deployment/data-flow evidence and automated
  tenant-region tests demonstrate storage, backup, logging, and provider
  routing honor the configured region.
- **Phase / status:** Phase 9; Not implemented.

### SEC-OPS — Operational security and resilience

#### SEC-OPS-001 — Record attributable security events

- **Requirement:** Record authentication, authorization, policy version and
  decision, grant/delegation, approval, administrative change, integration
  change, and enforcement outcome events with actor/service identity, tenant,
  timestamp, correlation ID, and result. Minimize payloads and protect event
  integrity and access separately from the audited operation.
- **Rationale:** Enables investigation, accountability, and control validation.
- **Priority / module / threats:** P1; Audit/monitoring;
  TM-PLAT-004/008/010, TM-AGENT-001/005.
- **Verification / acceptance:** Integration tests assert each listed operation
  emits a complete attributable event; tamper tests detect modification and
  ordinary tenant/admin roles cannot alter retained records.
- **Phase / status:** Phase 4; Partially implemented for policy lifecycle
  changes in Phase 1.3 (durable version-linked events commit atomically with
  policy state and are append-only for the application role; complete audit
  coverage, cryptographic integrity, and privileged-operator protection do
  not exist).

#### SEC-OPS-002 — Manage operational secrets safely

- **Requirement:** Store deployment and provider credentials only in an
  approved secret-management mechanism; restrict access to workload identity,
  rotate on schedule/incident, and prohibit secret values in CI output,
  repository, artifacts, and support tickets.
- **Rationale:** Deployment credentials can bypass application authorization.
- **Priority / module / threats:** P1; Operations/CI;
  TM-PLAT-006/009/010.
- **Verification / acceptance:** Access review identifies each secret and
  owner; automated scans of repository/artifacts/logs and rotation/revocation
  drills meet the published rotation objective.
- **Phase / status:** Phase 7; Unverified (no deployment secrets or manager
  configured in this repository).

#### SEC-OPS-003 — Prepare incident response and data recovery

- **Requirement:** Before hosted release, maintain an incident response plan
  covering credential revocation, tenant containment, evidence preservation,
  customer notification, privacy escalation, and recovery ownership. Back up
  required persistent data and test restoration against documented recovery
  objectives.
- **Rationale:** Security controls cannot prevent all compromise or data loss.
- **Priority / module / threats:** P1; Operations;
  TM-PLAT-006/007/008/009/010/011.
- **Verification / acceptance:** A tabletop exercises the response plan and a
  restore drill meets published RTO/RPO for each in-scope data store; actions
  and gaps are tracked.
- **Phase / status:** Phase 10; Not implemented (policy persistence exists,
  but production backups, incident response, and recovery verification do
  not).

#### SEC-OPS-004 — Harden production deployment boundaries

- **Requirement:** Production deployment must use supported patched runtime
  versions, private-by-default service networking, TLS, least-privilege
  workload identities, controlled egress, non-root execution where supported,
  and separate development/staging/production credentials.
- **Rationale:** Runtime misconfiguration can expose the service or its
  credentials regardless of application logic.
- **Priority / module / threats:** P1; Hosting/release;
  TM-PLAT-001/006/009/011/012.
- **Verification / acceptance:** Deployment configuration review and automated
  external exposure scan demonstrate only documented routes are reachable,
  TLS is enforced, egress is bounded, and production does not share
  development credentials.
- **Phase / status:** Phase 7; Unverified (deployment infrastructure absent).

#### SEC-OPS-005 — Specify safe dependency failure behavior

- **Requirement:** Every runtime dependency must have bounded timeout,
  cancellation, retry budget, health signal, and documented failure behavior.
  Authorization/enforcement dependencies must fail closed for protected
  operations; retries must not duplicate side effects.
- **Rationale:** Outages and retry storms must not bypass security or amplify
  impact.
- **Priority / module / threats:** P0; Runtime/platform operations;
  TM-PLAT-011, TM-AGENT-001/005/009/011.
- **Verification / acceptance:** Fault-injection tests for each dependency
  demonstrate the documented timeout/fallback; protected actions are denied
  and non-idempotent operations are not duplicated on retry.
- **Phase / status:** Phase 2; Not implemented (no runtime dependencies or
  enforcement integration).

#### SEC-OPS-006 — Maintain vulnerability and dependency response

- **Requirement:** Inventory direct/transitive production dependencies,
  monitor security advisories, assign remediation deadlines based on severity
  and exposure, and record exceptions with owner, compensating control, and
  expiry.
- **Rationale:** Known vulnerable dependencies can compromise the platform
  before application logic is reached.
- **Priority / module / threats:** P1; Engineering/operations;
  TM-PLAT-009/011.
- **Verification / acceptance:** CI or scheduled scanning produces an
  attributable dependency report; a seeded vulnerable dependency is detected
  and follows the documented remediation/exception workflow.
- **Phase / status:** Phase 7; Not implemented as a vulnerability-management
  process (exact dependency versions and lockfile are present).

#### SEC-OPS-007 — Exercise regional resilience where promised

- **Requirement:** If multi-region availability or regional failover is
  offered, document failure domains, data replication consistency, tenant
  routing, and recovery authority; ensure failover cannot relax authorization
  or tenant isolation.
- **Rationale:** Availability features must not create split-brain policy or
  cross-region disclosure.
- **Priority / module / threats:** P2; Scale/resilience;
  TM-PLAT-003/008/011, TM-AGENT-009.
- **Verification / acceptance:** A controlled failover exercise demonstrates
  the published recovery objective and verifies policy-version consistency,
  tenant isolation, and audit continuity.
- **Phase / status:** Phase 10; Not implemented.

### SEC-TEST — Security testing and validation

#### SEC-TEST-001 — Test authentication, authorization, and tenant isolation

- **Requirement:** Maintain automated negative and positive tests for each
  identity state, role/action pair, resource ownership, tenant boundary, and
  session lifecycle on all protected APIs and data paths.
- **Rationale:** Access-control defects are high-impact and regress easily.
- **Priority / module / threats:** P0; API/control plane;
  TM-PLAT-002/003/010.
- **Verification / acceptance:** CI executes the authorization matrix and
  cross-tenant suite on every change; removing a required check causes a
  failing test.
- **Phase / status:** Phase 1.4 and Phase 6 (both retained; product-owner
  decision dated 2026-12-05). Phase 1.4 covers authentication, identity,
  membership, authorization, and currently implemented protected APIs. Phase
  6 covers future console/SaaS surfaces and their authorization/isolation
  tests. Partially implemented: JWT, role, RLS, tenant, revocation-race, and
  restricted-role PostgreSQL tests exist; provider/session lifecycle and all
  protected API/resource paths do not. The full requirement is not satisfied.

#### SEC-TEST-002 — Test policy semantics and bypasses

- **Requirement:** Maintain unit and integration test vectors for allow,
  deny, precedence, default-deny, invalid configuration, version changes,
  rollback, AI-score independence, and sensitive approval requirements.
- **Rationale:** A syntactically valid but semantically unsafe policy can
  authorize harmful operations.
- **Priority / module / threats:** P0; Policy engine;
  TM-PLAT-004, TM-AGENT-001/012.
- **Verification / acceptance:** CI evaluates a reviewed policy corpus;
  unauthorized and ambiguous cases deny; an AI recommendation/score alone
  never changes an authorization result.
- **Phase / status:** Phase 1; Partially implemented (pure evaluator semantics,
  lifecycle publication/rollback domain tests, real PostgreSQL persistence,
  RLS, concurrency and atomic-event integration tests exist; approval
  workflows, AI-score integration tests, and runtime bypass tests do not).

#### SEC-TEST-003 — Prove runtime interception cannot be bypassed

- **Requirement:** For every supported tool/runtime adapter, test direct
  alternate paths, parameter changes, missing/forged decisions, stale policy,
  retries, and executor behavior at the side-effect boundary.
- **Rationale:** An untested or optional middleware hook is not enforcement.
- **Priority / module / threats:** P0; Runtime adapter/executor;
  TM-AGENT-001/003/005/009.
- **Verification / acceptance:** Integration tests observe the downstream
  side effect and prove it does not occur in any denied, bypass, or invalid
  decision case.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-TEST-004 — Test input validation and injection boundaries

- **Requirement:** Fuzz and test API schemas, parsers, canonicalization,
  content-type handling, size limits, URL validation, and unsafe output
  handling for all untrusted boundaries.
- **Rationale:** Schema and parser disagreement can bypass policy or expose
  internal services.
- **Priority / module / threats:** P1; API/integrations;
  TM-PLAT-001/007/012, TM-AGENT-002/003/010.
- **Verification / acceptance:** CI runs bounded property/fuzz tests for
  supported parsers and regression tests for known malformed/injection
  cases; SSRF tests cannot reach restricted address ranges.
- **Phase / status:** Phase 1; Not implemented for product inputs.

#### SEC-TEST-005 — Test secret leakage and supply-chain controls

- **Requirement:** Scan source, history where available, build artifacts,
  dependency manifests, and CI logs for secrets and known vulnerable
  dependencies; test that untrusted CI jobs cannot access release
  credentials.
- **Rationale:** Prevents preventable credential disclosure and malicious
  dependency/release paths.
- **Priority / module / threats:** P1; Repository/CI/release;
  TM-PLAT-006/009.
- **Verification / acceptance:** CI blocks a seeded secret canary and a
  configured vulnerable dependency policy violation; workflow permission
  tests/review show no release secret in untrusted jobs.
- **Phase / status:** Phase 7; Not implemented as automated scanning; lockfile
  install is present.

#### SEC-TEST-006 — Verify privacy, retention, and deletion

- **Requirement:** Test that data capture follows explicit settings, access is
  tenant-scoped, retention expiry removes or renders data inaccessible across
  derivatives, and deletion requests are attributable.
- **Rationale:** Privacy settings and deletion must work across replicas and
  secondary stores, not just UI state.
- **Priority / module / threats:** P1; Data lifecycle;
  TM-PLAT-003/007/008.
- **Verification / acceptance:** End-to-end lifecycle test inserts synthetic
  records, verifies authorized access only, disables capture, expires/deletes
  data in all documented stores, and confirms no retained export/index
  remains beyond the defined window.
- **Phase / status:** Phase 6; Not implemented for retention/deletion controls
  (policy lifecycle persistence exists, but expiry, deletion, and derived
  data lifecycle paths are not implemented).

#### SEC-TEST-007 — Test timeouts, replay, and failure modes

- **Requirement:** Use deterministic fault injection to test timeout,
  partition, duplicate delivery, clock skew, cancellation, stale cache, retry,
  queue saturation, and dependency recovery for every security-relevant
  workflow.
- **Rationale:** Failure behavior is part of authorization correctness.
- **Priority / module / threats:** P0; Policy/runtime/operations;
  TM-PLAT-011, TM-AGENT-005/009/011.
- **Verification / acceptance:** CI/integration suite proves protected
  operations fail closed, replay is rejected, non-idempotent work is not
  duplicated, and recovery restores service without policy weakening.
- **Phase / status:** Phase 2; Not implemented.

#### SEC-TEST-008 — Run adversarial agent and abuse-case evaluations

- **Requirement:** Maintain a versioned test corpus for prompt injection,
  poisoned content, malicious tool outputs, delegation abuse, data
  exfiltration, impersonation, and downstream agent influence for each
  supported integration. Report coverage and limitations.
- **Rationale:** Conventional unit tests do not represent adversarial agent
  behavior.
- **Priority / module / threats:** P1; Attack lab/benchmark;
  TM-AGENT-002/003/004/006/007/008/012.
- **Verification / acceptance:** Release candidate runs the corpus against
  each supported adapter; failures block claims of protection for affected
  scenarios and results preserve model/integration version and reproducible
  inputs.
- **Phase / status:** Phase 5; Not implemented.

#### SEC-TEST-009 — Obtain independent security assessment

- **Requirement:** Before enterprise-scale claims or broad production
  expansion, commission an independent assessment of the hosted control plane,
  tenant isolation, identity, policy, runtime integrations, and incident
  controls; track findings to verified closure or documented risk acceptance.
- **Rationale:** Internal tests cannot provide independent assurance.
- **Priority / module / threats:** P2; Product-wide;
  TM-PLAT-002/003/004/009/010, TM-AGENT-001/004/009.
- **Verification / acceptance:** A scoped report exists, critical/high findings
  are closed and retested or explicitly risk-accepted by an authorized owner,
  and exclusions are disclosed.
- **Phase / status:** Phase 9; Not implemented.

## Priority distribution and phase mapping

| Category  |     P0 |     P1 |    P2 |    P3 |  Total |
| --------- | -----: | -----: | ----: | ----: | -----: |
| SEC-PLAT  |      7 |      3 |     1 |     0 |     11 |
| SEC-AGENT |      5 |      4 |     1 |     0 |     10 |
| SEC-DATA  |      3 |      4 |     1 |     0 |      8 |
| SEC-OPS   |      1 |      5 |     1 |     0 |      7 |
| SEC-TEST  |      4 |      4 |     1 |     0 |      9 |
| **Total** | **20** | **20** | **5** | **0** | **45** |

| Roadmap phase                                        | Security requirements planned                                                                                               |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Phase 0 — Product & Engineering Foundation           | SEC-DATA-001 (data inventory/minimization baseline)                                                                         |
| Phase 1 — Security Core & Policy Engine              | SEC-PLAT-004, SEC-PLAT-007, SEC-AGENT-003, SEC-DATA-003, SEC-TEST-001/002/004                                               |
| Phase 2 — Developer Experience & Runtime Integration | SEC-PLAT-006, SEC-AGENT-001/002/004/005/006/007, SEC-OPS-005, SEC-TEST-003/007                                              |
| Phase 3 — Agent Inventory, Evidence & Assessment     | SEC-PLAT-005, SEC-AGENT-008, SEC-DATA-006                                                                                   |
| Phase 4 — Audit, Monitoring & Approval Workflows     | SEC-AGENT-009, SEC-OPS-001                                                                                                  |
| Phase 5 — Attack Lab & Security Benchmark            | SEC-TEST-008                                                                                                                |
| Phase 6 — Web Console & SaaS Control Plane           | SEC-PLAT-001/002/003, SEC-DATA-002/005/007, SEC-TEST-001/006                                                                |
| Phase 7 — Commercial Developer Release               | SEC-PLAT-009, SEC-PLAT-010 minimum resource-consumption release dependency, SEC-DATA-004, SEC-OPS-002/004/006, SEC-TEST-005 |
| Phase 8 — Team & Business Governance                 | SEC-PLAT-008                                                                                                                |
| Phase 9 — Enterprise Capabilities                    | SEC-PLAT-011, SEC-DATA-008, SEC-TEST-009                                                                                    |
| Phase 10 — Production Hardening & Scale              | SEC-PLAT-010, SEC-OPS-003/007                                                                                               |
| Phase 11 — Growth & Ecosystem Expansion              | SEC-AGENT-010                                                                                                               |

P0/P1 requirements have an explicit phase and verification method above.
Dependencies may require foundational work before a phase target; the target
does not authorize shipping a protected capability without its P0 gate.
SEC-TEST-001 is intentionally mapped to both Phase 1 and Phase 6: its
requirement-level phase assignment is Phase 1.4, while the existing Phase 6
mapping is retained for later console and SaaS surfaces. Phase 1 verification
does not satisfy the broader requirement for future protected surfaces.
Product-owner decision dated 2026-12-05 confirms this dual mapping. SEC-PLAT-010
remains assigned to Phase 10; the minimum resource-consumption controls
accepted before Phase 7 commercial release are a formal dependency, not a
change in ownership.

## Verification lifecycle

- **Unit:** Pure policy semantics, schema validation, canonicalization,
  grant-expiry, and redaction behavior.
- **Integration/service:** Identity-provider behavior, database tenant scoping,
  policy service, credential broker, tool adapter, approval, audit, and
  injected dependency failures.
- **End-to-end:** Browser/API authorization, tenant journeys, consent, data
  capture settings, deletion, and attributable audit outcomes.
- **Adversarial:** Prompt/indirect injection, malicious tool/provider,
  delegation, replay, exfiltration, impersonation, and resource exhaustion
  against supported integrations.
- **Independent:** External penetration testing, architecture review, and
  targeted review of tenant isolation, policy enforcement, identity, and
  release infrastructure before appropriate commercial/enterprise claims.

Tests establish evidence for the tested versions and paths only. A passing
simulation or static scan does not establish runtime enforcement, agent safety,
or protection of unsupported integration paths.
