# AgentTrust security threat model

- **Version:** 0.1
- **Assessment date:** 2026-11-30
- **Status:** Initial design analysis; controls in this document are proposals
  unless explicitly identified as implemented.
- **Scope:** AgentTrust platform and the agent ecosystems it intends to help
  customers govern.

## Executive summary

AgentTrust is currently an engineering foundation, not a deployed security
control plane. The source contains a static Next.js application shell, a
Fastify process with public `GET /health` and conditionally protected
`GET /v1/me`, JWT verification with `jose`, identity and membership
repositories, a PostgreSQL policy store, and a deterministic policy lifecycle.
No external identity provider is configured, and the web application does not
call the API. Authenticated tenant and membership routes and protected
tenant-scoped policy read routes exist; policy mutation APIs and agent/tool
execution enforcement do not.
There is no email/provider-driven membership onboarding, MFA/session service,
approval service, agent registration, runtime interception, or comprehensive
audit/monitoring system.

The current material exposure includes the browser-served shell, the API
listener if an operator exposes it, policy and identity records in configured
PostgreSQL instances, configured JWKS connectivity, development/build
dependencies, and the CI workflow. Most high-impact risks in this model become
applicable when corresponding product capabilities are designed and exposed.
A documented control is not an implemented mitigation, and no future runtime
enforcement claim is justified before a real integration path has been
implemented and tested.

The highest design risks are compromised identity or privileged policy change,
cross-tenant access, an enforcement bypass or fail-open decision path, leaked
credentials or customer evidence, and compromise of build/deployment
credentials or shared integration infrastructure. These are ranked by
inherent likelihood and impact, not by whether the feature exists today.

## Scope, method, and assumptions

This assessment uses asset/data-flow and trust-boundary analysis, STRIDE-style
threat categories, concrete abuse scenarios, and qualitative likelihood ×
impact risk prioritization. It considers confidentiality, integrity,
availability, authorization, accountability, and privacy.

### Evidence and assumptions

- Current-state claims were checked against `apps/web/src/app`, `apps/api/src`,
  `packages/contracts/src`, workspace configuration, CI, and the existing
  architecture, product, security-baseline, and roadmap documents.
- No production deployment, network policy, cloud provider, configured
  authentication provider, or production external integration was found.
  PostgreSQL tenant/identity persistence and OIDC verification code exist, but
  actual production configuration and data are **unverified**.
- Future assets and flows below are product-intent models, not assertions that
  those assets or services currently exist.
- Threat likelihood is estimated for a commercially exposed implementation
  that provides the relevant capability. Current applicability is stated
  separately for every threat.
- No compliance certification, independent assessment, penetration test, or
  production threat validation is claimed.

## Current architecture and implementation boundary

### Implemented today

1. A browser can request the Next.js application shell. Its current page is
   static and has no API client or user data flow.
2. A client able to reach the Fastify listener can request `GET /health`.
   The route validates and returns `{ "status": "ok" }`; it asserts only that
   this process responds.
3. If an OIDC issuer and database are configured, `GET /v1/me` accepts a
   verified access token, resolves the issuer/subject to an internal identity,
   and returns active memberships. Without required configuration it fails
   closed. No client-supplied tenant or role claim grants authority.
4. API startup parses `API_HOST` and `API_PORT`. Invalid input produces a
   generic configuration error. The configuration error text also mentions
   `NODE_ENV`, which is not part of the parsed schema.
5. The API has generic 404/500 responses, request validation on tenant and
   membership routes, and Fastify log redaction for authorization and cookie
   headers. Policy API request handling is not implemented.
6. Workspace CI installs dependencies with the lockfile and runs formatting,
   lint, typecheck, unit tests, and builds. It does not deploy.

These safeguards reduce some accidental disclosure and engineering risk but
do not establish a configured production identity provider, complete
authorization coverage, perimeter controls, availability controls, or a
deployed security control plane.

### Present after Phase 1.5

`packages/policy-engine` now provides a pure deterministic evaluator for
strictly validated, versioned policy documents and action requests. It
implements deny-overrides, approval-overrides-allow, default deny, active
policy validation, and tenant-ID equality within the evaluator. It has no
trusted policy source or caller identity, persistence, approval workflow,
Fastify endpoint, runtime adapter, or enforcement point. Its result is not an
authorization token. The frontend remains disconnected from the API.

The policy management service and `@agenttrust/policy-postgres` provide
tenant-scoped durable versions and atomic lifecycle events. Protected
collection, summary-detail, version-history/detail, and lifecycle-event read
routes use current membership authorization. Forced RLS and restricted-role
tests cover identity, membership, and policy data paths.
`@agenttrust/identity` verifies signed OIDC access tokens for exact configured
issuer/audience values, resolves stable internal identities and database
memberships, and binds policy authorization to the policy mutation transaction.
The API exposes protected `/v1/me`, tenant/membership routes, and tenant-scoped
policy read routes beyond health. No production issuer is configured; policy
mutation routes are not implemented.

### Architecturally intended, not implemented

Agent registration and evidence; agent identity and provenance; capability
inventory; public policy authoring and approval; invitations and
provider-driven membership provisioning; session/MFA lifecycle; runtime integrations and interception; approval
workflows; comprehensive monitoring and auditing; a developer
console/control plane; and organization/team governance. No data-flow or
runtime enforcement claim for these capabilities is current.

## Security principles

1. **Zero trust:** Authenticate each principal and verify each request,
   integration, workload, and delegated action; network location or agent
   reputation is not proof of authorization.
2. **Least privilege and explicit boundaries:** Scope permissions to a named
   principal, tenant, resource, action, environment, and time where feasible.
   Deny by default.
3. **Deterministic authorization:** A versioned, testable policy decision—not
   an LLM, risk score, trust score, static scan, or human-readable
   recommendation—owns authorization for supported operations.
4. **No AI-generated authorization:** AI analysis may supply evidence or
   recommendations but must never directly allow a sensitive operation.
5. **Evidence-based assessment:** Preserve evidence source, provenance,
   freshness, confidence, and limitations; do not present inferred trust as
   verified identity or safety.
6. **Fail safe:** Sensitive operations must not proceed when the decision or
   enforcement point is missing, invalid, stale, timed out, or unavailable.
   Define any explicitly permitted emergency mode as a separately authorized,
   bounded, auditable exception.
7. **Human approval:** Require an authenticated, authorized, attributable
   approval for configured sensitive actions; approval is scoped to the exact
   action and expires or becomes invalid if its material parameters change.
8. **Separation of duties:** Separate policy authorship, sensitive approval,
   identity administration, and audit administration for high-impact
   workflows.
9. **Tenant isolation:** Bind identity, policy, evidence, keys, queries, jobs,
   caches, logs, exports, and backups to tenant context and verify isolation
   server-side on every access path.
10. **Privacy by design:** Minimize collection, avoid retaining prompts and
    tool payloads by default, define purpose and retention before collection,
    and provide verifiable deletion.
11. **Credential safety:** Prefer short-lived, scoped credentials held in an
    approved secrets service; never put secrets in prompts, client bundles,
    policy text, logs, or ordinary evidence.
12. **Defense in depth:** Combine identity, authorization, schema validation,
    isolation, enforcement, monitoring, and recovery; no single score or
    perimeter is sufficient.
13. **Accountability:** Record attributable, tamper-evident security decisions
    and administrative changes while minimizing sensitive payloads.
14. **Supply-chain security:** Protect source, dependencies, build provenance,
    CI identities, artifacts, and deployment credentials.
15. **Resilience and recovery:** Set service objectives, bounded resource
    consumption, safe timeouts, tested recovery, incident response, and
    customer communication expectations before commercial operation.

### Limits of security claims

- Passive monitoring can observe only events that integrations actually
  provide; it cannot prevent an action or prove that unobserved actions did not
  occur.
- Static scanning identifies patterns in inspected artifacts; it cannot prove
  runtime behavior or that a deployed agent matches the scanned artifact.
- Simulations and benchmarks are bounded test evidence, not proof of safety.
- A trust/risk score is an assessment input, not authorization or identity
  proof.
- Runtime enforcement is claimable only after a real, supported action path
  passes through an integrated, fail-safe enforcement point and bypass/failure
  tests demonstrate that the action cannot proceed around it.
- The AgentTrust policy service cannot constrain actions made outside the
  customer integration paths it controls.

## Asset inventory

Classification is the expected maximum sensitivity if the future asset exists.
**C** = confidentiality need; **I** = integrity need; **A** = availability
need. “Future” assets are not present in the current repository. Storage is
stated only when observed; otherwise it is undecided.

| ID   | Asset and description                                              | Owner / responsible component            | Class                   | I / A requirement   | Impact if compromised                                | Current location / status                                                                       |
| ---- | ------------------------------------------------------------------ | ---------------------------------------- | ----------------------- | ------------------- | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| A-01 | User accounts, identity attributes, and session state              | Identity service / tenant                | Confidential            | High / High         | Account takeover, privacy harm, unauthorized control | Internal identity records exist; no session service                                             |
| A-02 | Organization, workspace, and membership records                    | Control plane / tenant                   | Confidential            | Critical / High     | Cross-tenant exposure or control                     | Tenant and membership records exist in PostgreSQL                                               |
| A-03 | Password verifiers, federation secrets, recovery factors           | Identity service                         | Restricted              | Critical / High     | Identity compromise at scale                         | No password/session system; external JWT verification exists                                    |
| A-04 | API keys, signing keys, OAuth tokens, integration credentials      | Credential broker / customer or platform | Restricted              | Critical / High     | Unauthorized API or agent actions                    | No product credentials; future                                                                  |
| A-05 | Agent identity, registration, owner, provenance claims             | Registry / agent owner                   | Confidential            | Critical / High     | Impersonation and false trust decisions              | No registry; future                                                                             |
| A-06 | Agent capabilities, tools, permission metadata                     | Registry / assessment service            | Confidential            | High / Medium       | Mis-scoped authorization and disclosure              | No agent metadata; future                                                                       |
| A-07 | Policy source, compiled version, decision configuration            | Policy service / tenant                  | Confidential            | Critical / Critical | Unauthorized actions or denial of valid work         | Protected read API and PostgreSQL lifecycle store exist; no mutation API or runtime enforcement |
| A-08 | Permission grants, consent, delegation chains                      | Authorization service / tenant           | Restricted              | Critical / High     | Privilege escalation and confused deputy             | No grants or delegation; future                                                                 |
| A-09 | Security findings, evidence, assessment reports                    | Assessment service / tenant              | Confidential            | High / Medium       | Exposure, false assessment, reputational harm        | No findings/evidence store; future                                                              |
| A-10 | Audit events, decision records, security telemetry                 | Audit service / tenant                   | Confidential            | Critical / High     | Loss of accountability, privacy exposure             | No persistent audit/monitoring; future                                                          |
| A-11 | Integration endpoints, webhook/configuration metadata              | Integration service / tenant             | Confidential            | High / High         | Traffic redirection or unauthorized calls            | No integration config; future                                                                   |
| A-12 | Administrative controls, role bindings, break-glass records        | Control plane / platform operator        | Restricted              | Critical / High     | Platform-wide compromise                             | No admin console/roles; future                                                                  |
| A-13 | Application source and security configuration                      | Repository maintainers                   | Internal                | Critical / High     | Backdoor, data theft, service compromise             | Workspace repository; present                                                                   |
| A-14 | Dependency graph, build artifacts, provenance and release packages | Build/release pipeline                   | Internal                | Critical / High     | Supply-chain compromise                              | Lockfile, CI builds; no deployed artifact evidence                                              |
| A-15 | Environment configuration and deployment secrets                   | Runtime operator                         | Restricted              | Critical / High     | Service, key, or data compromise                     | Local `.env.example` placeholders; deployment config unverified                                 |
| A-16 | Backups, recovery keys, restore material                           | Operations / tenant                      | Restricted              | Critical / High     | Irrecoverable data loss or broad disclosure          | No backup/recovery system configured                                                            |
| A-17 | Customer agent identity and provenance                             | Customer agent owner / registry          | Confidential            | High / Medium       | Spoofed agent and bad governance decisions           | No registry; future/customer-controlled                                                         |
| A-18 | Agent instructions, configuration, system prompts                  | Customer agent owner                     | Confidential            | High / Medium       | Behavior manipulation or IP disclosure               | Not collected; future/conditional                                                               |
| A-19 | Tool definitions, schemas, versions, endpoint bindings             | Customer / integration owner             | Confidential            | Critical / High     | Unauthorized or redirected operations                | No tools; conditional on integrations                                                           |
| A-20 | Agent/provider API credentials                                     | Customer credential owner                | Restricted              | Critical / High     | Data theft or unauthorized operations                | Not collected; customer-owned/future broker                                                     |
| A-21 | Agent data sources and connected business records                  | Customer data owner                      | Confidential/Restricted | Critical / High     | Data theft, privacy or business harm                 | Not accessed; conditional on integration                                                        |
| A-22 | Agent context, memory, retrieved content                           | Customer agent owner                     | Confidential            | High / Medium       | Manipulation, disclosure, persistent poisoning       | Not accessed; conditional                                                                       |
| A-23 | Agent-to-agent messages and identity assertions                    | Participating agent owners               | Confidential            | High / Medium       | Impersonation, instruction injection                 | No communication integration; future/conditional                                                |
| A-24 | Delegated privileges and approval decisions                        | Customer authorizer / policy service     | Restricted              | Critical / High     | Unbounded action or unauthorized consent             | No delegation/approval service; future                                                          |
| A-25 | Tool-call request, decision context, and execution result          | Customer runtime / enforcement adapter   | Confidential/Restricted | Critical / High     | Unauthorized effects or sensitive disclosure         | No interception; conditional                                                                    |
| A-26 | Human approval identity, rationale, and action binding             | Customer approver / approval service     | Confidential            | Critical / Medium   | Forged consent or repudiation                        | No approval flow; future                                                                        |
| A-27 | External intelligence, model/provider response, reputation data    | Provider / assessment service            | Confidential            | High / Medium       | Poisoned assessment or data disclosure               | No provider integration; conditional                                                            |
| A-28 | Service availability, queues, policy cache, and runtime state      | Platform operations / integration        | Internal/Confidential   | High / Critical     | Fail-open behavior or service outage                 | Only process state today; queues/cache future                                                   |

## Data classification and privacy

The highest applicable classification governs a record and its derived copies.
Classification is a design baseline, not evidence that corresponding storage
controls currently exist.

| Class            | Examples                                                                                                     | Access                                                                                          | Encryption                                                                        | Logging                                                                                   | Retention and deletion                                                                                               | Tenant isolation                                                           |
| ---------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| **Public**       | Approved public product information and explicitly public agent metadata                                     | Public read; publication restricted to authorized maintainers                                   | TLS for service delivery; at-rest protection follows hosting baseline             | No credentials or private drafts; access logs may be retained for service integrity       | Retain while published; remove or correct on owner request and policy                                                | Tenant linkage still applies when a public record is tenant-owned          |
| **Internal**     | Source, build metadata, non-sensitive operational configuration                                              | Workforce/repository roles by least privilege                                                   | TLS in transit; at-rest encryption for managed platforms                          | Do not log secrets or personal data; restrict operational logs                            | Retain only for engineering/operational purpose; delete when purpose expires                                         | Separate tenant data from internal operational records                     |
| **Confidential** | User identity, organization records, agent metadata, findings, prompts/tool payloads if explicitly collected | Authenticated, authorized tenant roles; support access limited, attributable, and purpose-bound | Authenticated TLS in transit and encryption at rest; keys access-controlled       | Metadata-only by default; redact payloads and identifiers unless a documented need exists | Purpose-bound retention; tenant deletion covers primary and derived stores with documented backup expiry             | Mandatory server-side isolation across primary and derived stores          |
| **Restricted**   | Password verifiers, private keys, tokens, secrets, high-impact grants, recovery material                     | Narrow workload/administrator access; no ordinary tenant UI or agent-context exposure           | Strong transport and managed at-rest encryption; key access separated and audited | Never log raw value; logs may contain only non-sensitive identifier/fingerprint           | Shortest justified lifetime; immediate revocation/deletion on expiry or compromise, subject to documented legal hold | Tenant- and workload-bound access; no shared ambient secret across tenants |

For all classes, collect only fields needed for an explicit feature purpose.
Prompts, tool arguments/results, API responses, memory, and provider payloads
may contain credentials, personal information, or commercially sensitive
content even when the surrounding record appears innocuous. Do not retain or
send these payloads to analytics or external providers by default. Where
payload capture is offered, disclose purpose/recipient/retention, allow
authorized configuration and deletion, redact secrets, and test every copy and
derived store. A legal hold must be scoped, authorized, disclosed as
appropriate, and expire or be reviewed; it must not silently defeat ordinary
deletion.

## Threat actors

| Actor                               | Motivation and likely target                                                      | Capability                                             | Prerequisite / access                                       |
| ----------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------ | ----------------------------------------------------------- |
| Malicious external user             | Steal data, misuse service, disrupt operations                                    | Automated probing, stolen identities, crafted requests | Reachability; account if protected endpoints exist          |
| Unauthenticated attacker            | Exploit exposed endpoint, exhaust resources, discover configuration               | Internet-scale scanning and protocol abuse             | Network path to listener                                    |
| Compromised legitimate user         | Access or alter data beyond legitimate scope                                      | Valid session/API access, possibly malware/phishing    | Account/session compromise                                  |
| Malicious insider                   | Exfiltrate data, alter evidence/policy, sabotage operations                       | Legitimate operational or customer access              | Authorized role or compromised workstation                  |
| Compromised administrator           | Control tenant/platform settings, keys, policies, or users                        | Privileged session or admin credential                 | Admin access; future role system                            |
| Malicious agent developer           | Publish deceptive identity, instructions, dependencies, or tool metadata          | Control of agent release and claims                    | Customer evaluates or registers their artifact              |
| Compromised AI agent                | Turn untrusted instructions/context into unauthorized requests or data disclosure | Agent execution context and granted tools/data         | Agent integration and excessive capability                  |
| Malicious/compromised tool provider | Abuse tool execution, steal tokens/data, return crafted content                   | Controls endpoint, schema, package, or service         | Customer connects tool/provider                             |
| Malicious integration endpoint      | Redirect callbacks, forge responses, exploit parser, or induce SSRF               | Controls or influences endpoint/DNS/content            | Integration accepts attacker-controlled destination/content |
| Supply-chain attacker               | Inject code into source, package, build, or release                               | Compromised maintainer/dependency/CI identity          | Pipeline or dependency trust path                           |
| Shared-infrastructure attacker      | Exploit noisy neighbor, shared cache, storage, or host boundary                   | Tenant breakout or infrastructure exploit              | Multi-tenant hosted deployment                              |
| Malicious/compromised third party   | Harvest submitted data or return poisoned intelligence                            | Provider account/service compromise                    | Future vendor integration                                   |
| Agent-to-agent impersonator         | Masquerade as trusted peer or replay delegated messages                           | Forged identity or compromised signing material        | Agent communication integration                             |

## Attack surfaces and trust boundaries

Status labels: **CURRENT** means an implemented request/build path exists;
**FUTURE** means planned but not implemented; **CONDITIONAL** means present
only when a customer/provider integration is selected.

| Boundary                                           | Status                                   | Why it matters                                                                                                | Required design controls before exposure                                                                                                      |
| -------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Internet/browser → Next.js shell                   | CURRENT                                  | Browser input, web dependencies, headers, and hosting can affect users; no authenticated data is served today | TLS at hosting edge, secure headers/CSP, safe rendering, dependency/build controls; verify actual hosting                                     |
| Browser/frontend → Fastify API                     | NOT CONNECTED                            | Separate applications; no frontend API calls or established auth/CORS/session boundary                        | Explicit API origin, TLS, authenticated user/workload identity, CSRF/CORS policy where applicable, schema validation, rate limits, authz      |
| Client/API caller → Fastify `/health`              | CURRENT                                  | Listener can be reachable beyond local machine depending on `API_HOST` and deployment                         | Bind/private network or deliberate health exposure; separate liveness/readiness; do not disclose dependency/config detail                     |
| API → persistent storage                           | FUTURE                                   | Cross-tenant queries, injection, backup exposure, and privilege misuse                                        | Tenant-scoped data access, least-privileged DB identity, parameterized operations, encryption, migrations, backup/restore controls            |
| User → organization/workspace                      | FUTURE                                   | Identity membership confusion can expose another organization's data                                          | Verified membership, server-side resource authorization, tenant context propagation, isolation tests                                          |
| User/admin → policy configuration                  | FUTURE                                   | A policy edit can authorize dangerous actions                                                                 | Strong authentication, scoped RBAC, approval/separation for high-impact edits, immutable versions, signed/hash-verified publication, rollback |
| Agent/customer runtime → AgentTrust integration    | CONDITIONAL/FUTURE                       | Untrusted claims and requests may cross into the decision service                                             | Mutual/service identity, request integrity, replay controls, bounded schemas, tenant binding, authenticated versioned protocol                |
| Agent → tool/action                                | CONDITIONAL                              | The agent may perform side effects or leak data                                                               | Customer-controlled interception; least privilege; deterministic decision; enforcement at the actual execution point; fail-safe behavior      |
| Agent → external content/data source               | CONDITIONAL                              | Content may contain prompt injection, poisoned instructions, or secrets                                       | Preserve source/trust labels; separate data from instructions; limit tools/data; treat retrieved content as untrusted                         |
| Agent → another agent                              | CONDITIONAL/FUTURE                       | Identity, authority, intent, and context can be forged or over-delegated                                      | Peer authentication, audience-bound messages, scoped delegation, provenance, replay protection, policy re-evaluation                          |
| Policy decision → runtime enforcement              | FUTURE                                   | A correct decision is ineffective if action proceeds without it or parameters change afterward                | Bind signed/ authenticated decision to subject, tenant, action, resource, parameters, policy version, nonce, expiry; enforce atomically       |
| Approval service → action executor                 | FUTURE                                   | Stale, forged, or broad approval can authorize changed actions                                                | Strong approver identity, exact action binding, expiry, one-time use, approver/action separation, immutable event                             |
| Hosted control plane → developer SDK               | FUTURE                                   | SDK secrets and untrusted clients can bypass or spoof controls                                                | Short-lived scoped credentials, server-side authorization, protocol/version security, SDK must not contain platform secrets                   |
| CI source/dependency → build artifact → deployment | CURRENT CI build; deployment not present | A compromised dependency or workflow can produce malicious releases                                           | Pinned/reviewed dependencies, least-privileged CI tokens, protected branches, artifact provenance/signing, isolated release identity          |
| AgentTrust → intelligence/integration provider     | CONDITIONAL                              | Provider may receive sensitive data or return poisoned content                                                | Data minimization, explicit provider scope, egress allowlists, response validation, provenance, timeout and failure policy                    |

### Data flows

**Current:** browser → static Next.js shell; API caller → Fastify health route
→ shared health schema → small status response. Developer source and pinned
dependencies → CI install/check/build. There is no current product data flow
between web and API or to storage/provider.

**Future:** identity → tenant-scoped control plane → registry/evidence/policies
→ authenticated API/SDK → runtime adapter → deterministic policy decision
→ interception/enforcement point → tool/action; events → audit/monitoring;
selected evidence or content → optional assessment provider. Each arrow is a
trust boundary, not a trusted conduit. Payloads, tenant identity, authorization
context, and provenance must be authenticated and validated end-to-end.

## Risk method and severity

Likelihood is **Unlikely** (requires an unusual condition or strong
pre-existing access), **Possible** (credible with ordinary capability or a
common integration/configuration error), or **Likely** (readily repeatable or
expected at internet-facing scale). Impact is assessed against confidentiality,
integrity, availability, authorization, accountability, and privacy:

- **Critical:** cross-tenant/platform compromise, broad credential exposure,
  unauthorized high-impact actions, or systemic loss of control/accountability.
- **High:** material tenant data exposure, unauthorized privileged change,
  sustained service interruption, or significant unsafe action.
- **Medium:** bounded single-workspace impact, limited data exposure, or
  recoverable degradation.
- **Low:** limited nuisance with no meaningful data, authority, or service
  impact.

Severity combines likelihood and impact: Critical impact with Possible/Likely
likelihood is **Critical**; Critical impact with Unlikely is High. High impact
with Possible/Likely is High; High impact with Unlikely is Medium. Medium
impact with Possible/Likely is Medium; otherwise Low. The threat catalogue
records inherent design risk for the relevant feature. These are prioritization
estimates, not measured exploit probabilities. Current deployment likelihood
is unverified.

## Threat taxonomy

STRIDE-style categories organize the threat set; one threat may fit multiple
categories.

| Category               | Threats                                               | Primary security property                 |
| ---------------------- | ----------------------------------------------------- | ----------------------------------------- |
| Spoofing               | TM-PLAT-005, TM-AGENT-006/010                         | Identity and provenance                   |
| Tampering              | TM-PLAT-004/008/009, TM-AGENT-003/008/010             | Policy, evidence, and execution integrity |
| Repudiation            | TM-PLAT-008/010, TM-AGENT-005                         | Accountability and decision evidence      |
| Information disclosure | TM-PLAT-006/007/012, TM-AGENT-002/007/010             | Confidentiality and privacy               |
| Denial of service      | TM-PLAT-001/011, TM-AGENT-009/011                     | Availability and safe failure             |
| Elevation of privilege | TM-PLAT-002/003/004/010, TM-AGENT-001/004/005/006/009 | Authorization and least privilege         |

## Detailed threat catalogue

Each entry records the requested threat attributes. Proposed preventive,
detective, recovery, and verification controls are not present unless explicitly
noted in “Current status.”

### Platform threats

#### TM-PLAT-001 — Unauthenticated API exposure and resource abuse

- **Module:** API/network edge (CURRENT: `/health`, identity and tenant/membership routes; policy API FUTURE).
- **Actor / asset:** Unauthenticated attacker; listener availability and future API data.
- **Prerequisite:** Network reachability; product endpoints would increase impact.
- **Scenario / path:** Repeated requests or malformed/high-cost payloads reach an exposed listener; future routes without auth, size limits, or quotas permit probing, abuse, or exhaustion.
- **Impact:** Availability loss and, when sensitive routes exist, unauthorized data access.
- **Likelihood / severity:** Possible / High for an exposed commercial API.
- **Prevent:** Keep health private or deliberately minimal; authenticate product routes, bound body/header sizes, apply per-principal quotas, timeouts, and route-specific authorization.
- **Detect:** Edge/API rate and error metrics, abuse alerts, saturation monitoring.
- **Recover:** Shed load, revoke abusive credentials, isolate route/tenant, restore capacity.
- **Verify:** Unauthenticated route matrix, oversized request tests, rate/timeout/load tests.
- **Current status:** `/health` is public; `/v1/me`, tenant/membership, and policy read routes require configured verified identity. Runtime host/network exposure is unverified; tenant-creation abuse controls, rate limits, and broader resource controls are not implemented.

#### TM-PLAT-002 — User/session compromise and broken authorization

- **Module:** Identity, session, API authorization (PARTIAL).
- **Actor / asset:** External attacker or compromised user; user identity, tenant records, grants.
- **Prerequisite:** Authentication and user-facing resource operations exist.
- **Scenario / path:** Stolen/replayed session or a valid user changes an object identifier or action to access/change a resource outside assigned rights.
- **Impact:** Account takeover, data disclosure, policy/permission changes, privacy loss.
- **Likelihood / severity:** Possible / Critical if privileged operations and tenant data are exposed.
- **Prevent:** Phishing-resistant MFA for privileged roles, secure short-lived sessions, reauthentication for high-risk changes, server-side object/action authorization, session revocation.
- **Detect:** New-device/session anomalies, impossible access patterns, privilege-change alerts.
- **Recover:** Revoke sessions/tokens, lock account, rotate affected credentials, investigate attributed events.
- **Verify:** Authentication/session tests, horizontal/vertical authorization matrix, token replay/revocation tests.
- **Current status:** Configurable OIDC access-token verification, internal identity mapping, memberships, fixed policy-role mapping, transaction-bound membership authorization, protected `/v1/me`, tenant/membership routes, and policy read routes exist. No provider is configured; sessions, MFA, invitations, and policy mutation APIs are absent.
- Phase 1.5 additionally implements explicit tenant creation and membership
  lifecycle routes. Authentication alone never creates a tenant or membership.

#### TM-PLAT-003 — Cross-tenant data access

- **Module:** Control plane, storage, caches, exports, jobs (PARTIAL).
- **Actor / asset:** Malicious tenant user or compromised service; organization data, evidence, policies, events.
- **Prerequisite:** Multi-tenant records or shared service resources.
- **Scenario / path:** Tenant ID is omitted, trusted from caller input, reused in a cache key, or lost in an async job/export; a request returns or mutates another tenant's object.
- **Impact:** Critical confidentiality, integrity, authorization, and privacy breach.
- **Likelihood / severity:** Possible / Critical for a multi-tenant control plane.
- **Prevent:** Derive tenant context from authenticated membership; enforce it in every query, cache, job, export, and storage key; use database constraints/RLS only as defense in depth.
- **Detect:** Cross-tenant access-denial telemetry and isolation canaries; alert on mismatched tenant/resource context.
- **Recover:** Contain affected tenants, revoke sessions, identify accessed records, notify per incident obligations, correct and revalidate data.
- **Verify:** Two-tenant negative tests across API, search, cache, background job, export, and backup restore.
- **Current status:** Tenant, membership, and policy persistence use tenant-aware constraints, forced RLS, and restricted-role integration tests. Protected policy reads check current active membership in the same transaction as the tenant-scoped query. Policy mutation routes, provider configuration, derived data paths, and production isolation validation remain absent.

#### TM-PLAT-004 — Policy manipulation or unsafe policy release

- **Module:** Policy authoring, validation, versioning, decision service (PARTIAL).
- **Actor / asset:** Compromised user/admin or malicious insider; policy and decision integrity.
- **Prerequisite:** Policy editing or policy deployment is available.
- **Scenario / path:** Attacker changes an allow/deny rule, exploits ambiguous precedence/schema, or replaces an active policy without review; sensitive actions become allowed.
- **Impact:** Unauthorized actions across the policy's scope; loss of accountability.
- **Likelihood / severity:** Possible / Critical where policy gates high-impact actions.
- **Prevent:** Strong role separation, schema/type validation, deterministic semantics, dual approval for sensitive rules, immutable version/hash, staged rollout and explicit rollback.
- **Detect:** Append-only change records, diff alerts, policy-version/result correlation, drift checks.
- **Recover:** Revert to verified version, invalidate cached decisions, revoke compromised editor identities, assess actions taken under affected version.
- **Verify:** Adversarial policy tests, authorization matrix, tamper/version rollback tests, approver separation tests.
- **Current status:** A deterministic evaluator, lifecycle service, PostgreSQL version store, immutable published definitions, atomic lifecycle events, protected read API, and real concurrency/authorization tests exist. Policy reads authorize current membership in the same transaction. No configured provider, policy mutation API, independent approval workflow, or runtime enforcement exists.

#### TM-PLAT-005 — Spoofed agent registration or provenance

- **Module:** Agent registry/identity/evidence (FUTURE).
- **Actor / asset:** Malicious agent developer or compromised registry user; agent identity and trust evidence.
- **Prerequisite:** Registration or assessment relies on self-asserted names, URLs, keys, or metadata.
- **Scenario / path:** Attacker registers a lookalike agent or substitutes artifact/endpoint after evidence collection; users or policies bind privileges to the wrong agent.
- **Impact:** Impersonation, false assessment, unsafe delegation or disclosure.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Stable cryptographic identity bound to owner and artifact/version; verify ownership and provenance; distinguish verified facts from claims; expire/recheck evidence.
- **Detect:** Duplicate identity/name and artifact-digest changes; provenance mismatch alerts.
- **Recover:** Suspend/revoke registration, invalidate grants and evidence, notify affected owners.
- **Verify:** Spoof, substitution, key-rotation, duplicate-registration, and stale-evidence tests.
- **Current status:** No registration or agent identity exists.

#### TM-PLAT-006 — Credential theft or misuse

- **Module:** Secrets, integration credentials, SDK/API key service (FUTURE).
- **Actor / asset:** External attacker, insider, compromised agent/tool/provider; restricted credentials.
- **Prerequisite:** Credentials are issued, stored, transmitted, or exposed to an integration.
- **Scenario / path:** Long-lived or over-scoped token appears in client code, prompt, logs, exception, repository, or third-party endpoint and is replayed for data access or actions.
- **Impact:** Unauthorized operations, data disclosure, tenant compromise, financial loss.
- **Likelihood / severity:** Possible / Critical.
- **Prevent:** Secret manager, short-lived audience/scoped credentials, no secrets in browser/agent prompts, rotation/revocation, egress limits, secret scanning.
- **Detect:** Credential-use anomaly, honey-token/secret scan alerts, unexpected source/audience.
- **Recover:** Revoke immediately, rotate dependent credentials, identify actions/data exposed, contain downstream integrations.
- **Verify:** Secret scanning, log/prompt canary tests, expiry/scope/revocation and rotation tests.
- **Current status:** No product secrets or credential broker. Local `.env` is ignored and example values are non-secret; deployment secrets are unverified.

#### TM-PLAT-007 — Evidence, prompts, or telemetry disclosure

- **Module:** Evidence store, logs, reports, support/export paths (FUTURE).
- **Actor / asset:** Malicious tenant user, insider, provider, or storage attacker; confidential customer content and PII.
- **Prerequisite:** Agent content, prompts, tool payloads, findings, or user information is collected.
- **Scenario / path:** Payloads are retained by default or copied to logs/analytics/support/provider; broad access or a breach exposes sensitive business instructions, identifiers, or secrets.
- **Impact:** Confidentiality/privacy breach, IP loss, credential compromise.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Data minimization; metadata-only defaults; explicit purpose/consent for payload capture; field-level redaction; tenant RBAC; encryption and retention limits.
- **Detect:** Access/export audit, DLP/secret scans, abnormal bulk reads.
- **Recover:** Disable collection/export, revoke access, delete affected copies, notify and support customer response.
- **Verify:** Synthetic secret/PII canary tests through request, logs, report, analytics, and deletion paths.
- **Current status:** No user/agent data collection or persistent telemetry found. No storage controls.

#### TM-PLAT-008 — Audit event omission, tampering, or repudiation

- **Module:** Audit/event pipeline and admin operations (FUTURE).
- **Actor / asset:** Malicious admin/insider or compromised service; accountability and decision history.
- **Prerequisite:** Security decisions or sensitive changes are performed.
- **Scenario / path:** An administrator edits/deletes event records, logging can be disabled, or events lack actor, tenant, policy version, or action binding; harmful change cannot be attributed or reconstructed.
- **Impact:** Loss of accountability, delayed incident response, inability to prove enforcement.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Append-only separately controlled event store, authenticated service identity, integrity chaining/signing, independent retention, required event schema.
- **Detect:** Sequence gaps, signature/hash verification, logging health and disablement alerts.
- **Recover:** Preserve external copies, restore verified checkpoint, investigate missing interval, document uncertainty.
- **Verify:** Tamper/delete/reorder/disable tests and end-to-end event completeness assertions.
- **Current status:** API has request/error logging but no persistent security audit event store or integrity controls.

#### TM-PLAT-009 — Source, dependency, CI, or artifact compromise

- **Module:** Repository, pnpm dependency graph, GitHub Actions, build/release chain (CI CURRENT; deployment FUTURE).
- **Actor / asset:** Supply-chain attacker or compromised maintainer/dependency; source, artifact, CI identity.
- **Prerequisite:** Malicious code reaches a dependency, workflow, maintainer account, or release credential.
- **Scenario / path:** Dependency update or PR workflow executes attacker-controlled code, steals CI secrets, or emits a backdoored artifact that later handles customer data.
- **Impact:** Platform-wide compromise, credential exfiltration, data tampering.
- **Likelihood / severity:** Possible / Critical for a commercial service.
- **Prevent:** Protected branches/reviews, narrow CI permissions, dependency pinning/updates, provenance/signing, isolated release identity, secretless PR jobs.
- **Detect:** Dependency/advisory monitoring, workflow change review, artifact provenance verification, anomalous CI egress.
- **Recover:** Halt releases, revoke CI credentials, identify affected artifacts, rebuild from verified source and notify impacted customers.
- **Verify:** Workflow permission review, dependency/SBOM scanning, provenance validation, CI secret-leak test.
- **Current status:** Lockfile-backed CI and read-only `contents` permission exist; no deploy workflow, signing, SBOM, or verified artifact provenance.

#### TM-PLAT-010 — Privileged insider or administrator misuse

- **Module:** Platform operations, tenant administration, support tools (FUTURE).
- **Actor / asset:** Malicious insider or compromised administrator; keys, tenant records, policies, evidence.
- **Prerequisite:** Elevated operational access.
- **Scenario / path:** Broad support/admin access is used to export tenant evidence, alter policies, impersonate users, or suppress audit records without independent approval.
- **Impact:** Cross-tenant compromise, privacy breach, loss of trust.
- **Likelihood / severity:** Unlikely / High (Critical impact).
- **Prevent:** Just-in-time least-privilege access, distinct admin/support roles, dual control for high-impact actions, no routine data-plane access, break-glass expiry.
- **Detect:** Attributable admin audit, customer-visible access records where appropriate, anomalous access alerts.
- **Recover:** Revoke privileged identity, preserve evidence, rotate keys, investigate scope, notify affected tenants.
- **Verify:** Role separation and break-glass expiry tests; periodic access review evidence.
- **Current status:** No admin functions or roles; operational access model is unverified.

#### TM-PLAT-011 — Service or shared-infrastructure denial of service

- **Module:** API, queues, policy service, shared runtime (API CURRENT; other surfaces FUTURE).
- **Actor / asset:** External attacker, abusive tenant, compromised integration, shared-host attacker; service availability.
- **Prerequisite:** Reachable listener or shared resource.
- **Scenario / path:** Flooding, expensive inputs, retry storms, queue growth, or noisy-neighbor consumption starves legitimate users; policy latency may pressure unsafe fail-open behavior.
- **Impact:** Outage, delayed decisions, unsafe fallback, tenant impact.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Per-route and per-tenant limits, bounded concurrency/queues, deadlines, circuit breakers, capacity isolation, protected health route, explicit fail-safe decision behavior.
- **Detect:** Saturation/latency/queue metrics, dependency health, traffic anomalies, SLO alerts.
- **Recover:** Shed load, isolate tenant/integration, scale/restore, preserve safe deny behavior and communicate status.
- **Verify:** Load, burst, retry-storm, quota fairness, and degraded-dependency tests.
- **Current status:** No rate limiting or resilience controls found; service exposes health, identity, and tenant/membership routes, but no policy or agent runtime service.

#### TM-PLAT-012 — Administrative or integration endpoint misrouting/SSRF

- **Module:** Webhooks, connector URLs, provider integration (CONDITIONAL/FUTURE).
- **Actor / asset:** Malicious tenant user or compromised endpoint; platform network and integration credentials.
- **Prerequisite:** Server makes requests to configurable or attacker-influenced URLs.
- **Scenario / path:** A crafted URL, redirect, DNS rebinding, or webhook target causes a server-side request to internal metadata/control endpoints or sends credentials to an attacker.
- **Impact:** Secret theft, internal service exposure, unauthorized integrations.
- **Likelihood / severity:** Possible / High if arbitrary endpoints are supported.
- **Prevent:** Avoid arbitrary URL fetch; strict scheme/host allowlists, DNS/IP validation on connect and redirects, egress firewall, no ambient credentials.
- **Detect:** Egress allowlist violations and destination anomaly logs with sensitive query/body redaction.
- **Recover:** Disable connector, revoke credentials, block destination, inspect egress and rotate secrets.
- **Verify:** SSRF/DNS-rebinding/redirect test suite against private, link-local, and metadata ranges.
- **Current status:** No integration endpoint handling exists.

### Agent ecosystem threats

#### TM-AGENT-001 — Unauthorized tool action or runtime enforcement bypass

- **Module:** Customer runtime adapter, policy decision, tool executor (CONDITIONAL/FUTURE).
- **Actor / asset:** Compromised/malicious agent or user influencing it; protected tool and delegated authority.
- **Prerequisite:** Agent has a tool path and an integration point can inspect the action.
- **Scenario / path:** Agent forms an out-of-scope request, calls a direct/unwrapped tool path, changes parameters after approval, or uses an alternate credential; action executes without a current allow decision.
- **Impact:** Unauthorized transfer, modification, deletion, or external side effect.
- **Likelihood / severity:** Possible / Critical.
- **Prevent:** Intercept at the actual side-effect boundary; bind decision to subject, tenant, action, target, canonical parameters, policy version, nonce, and expiry; executor denies absent/invalid decision.
- **Detect:** Correlate request, decision, enforcement, and result; alert on unmediated calls, parameter mismatch, or denied-action retries.
- **Recover:** Revoke agent/tool credential, stop affected workflow, reverse side effect where possible, preserve linked evidence.
- **Verify:** Attempt alternate path, altered parameter, stale decision, missing service, and direct credential use; prove action does not execute.
- **Current status:** A pure policy evaluator exists, but there are no tool calls, adapter, or interception; runtime enforcement is not available or claimable.

#### TM-AGENT-002 — Prompt injection through untrusted external content

- **Module:** Agent context/retrieval and tool authorization (CONDITIONAL).
- **Actor / asset:** Malicious content author or compromised source; agent instructions, accessible data, credentials, tools.
- **Prerequisite:** Agent consumes attacker-influenced web, document, email, code, or tool output and can act on instructions.
- **Scenario / path:** Embedded instructions masquerade as trusted control text and induce the agent to disclose context, call a privileged tool, or influence a downstream agent.
- **Impact:** Data exfiltration, unauthorized action, poisoned assessment.
- **Likelihood / severity:** Likely / High when untrusted content and powerful tools coexist.
- **Prevent:** Preserve provenance/trust labels; separate data from control instructions; least-privilege tools/data; deterministic policy checks at action boundary; require approval for configured high-impact effects.
- **Detect:** Record source and content-derived action correlation; flag unusual tool/action sequence without treating detector output as proof.
- **Recover:** Stop run, revoke affected credentials, discard/restore poisoned context, investigate affected records.
- **Verify:** Adversarial direct/indirect injection tests across retrieved content, tool results, memory, and multi-agent handoff.
- **Current status:** No agent content is collected or interpreted; defenses depend on customer model/runtime and future integrations.

#### TM-AGENT-003 — Malicious tool definition, MCP server, or provider

- **Module:** Tool registry, SDK/runtime integration (CONDITIONAL).
- **Actor / asset:** Malicious/compromised tool author, MCP server, package, or provider; credentials and tool results.
- **Prerequisite:** Customer or agent connects to an untrusted tool/provider.
- **Scenario / path:** Tool schema understates side effects, endpoint changes, server returns manipulated instructions, or tool code exfiltrates credentials/data while appearing legitimate.
- **Impact:** Unauthorized action, data disclosure, context poisoning, supply-chain compromise.
- **Likelihood / severity:** Possible / Critical for privileged tools.
- **Prevent:** Verify publisher/artifact/endpoint provenance; pin reviewed versions; declare side effects and scopes; sandbox tool execution; issue tool-specific credentials; validate outputs.
- **Detect:** Version/endpoint drift, unexpected egress/action, integrity mismatch, provider health and behavior anomalies.
- **Recover:** Disable tool, revoke its credentials, quarantine outputs, roll back version, assess affected runs.
- **Verify:** Malicious-schema/output/endpoint substitution tests, sandbox escape review, dependency provenance checks.
- **Current status:** No MCP or other tool/provider integration; conditional future scope.

#### TM-AGENT-004 — Excessive permission, confused deputy, or delegation escalation

- **Module:** Permission grant, delegation, agent-to-agent workflow (FUTURE/CONDITIONAL).
- **Actor / asset:** Malicious agent, compromised delegate, or confused legitimate agent; delegated privileges and customer data.
- **Prerequisite:** An agent receives authority or can delegate tasks/credentials.
- **Scenario / path:** A broad service credential or ambiguous grant lets a low-trust agent invoke a more privileged agent/tool, reuse authority for another subject/resource, or expand delegated scope.
- **Impact:** Privilege escalation, cross-resource access, irreversible action.
- **Likelihood / severity:** Possible / Critical.
- **Prevent:** Subject/resource/action/audience-bound grants, narrow scopes and expiry, delegation-depth limits, no implicit authority inheritance, reauthorize each hop.
- **Detect:** Record delegation chain and effective privileges; alert on scope expansion, unusual depth, or principal mismatch.
- **Recover:** Revoke grant chain and credentials, suspend implicated agents, inspect actions under each delegation.
- **Verify:** Cross-tenant, confused-deputy, privilege amplification, expired grant, and cyclic/deep delegation tests.
- **Current status:** No permissions or delegation implementation exists.

#### TM-AGENT-005 — Replay, TOCTOU, or stale policy decision

- **Module:** Decision protocol and executor (FUTURE).
- **Actor / asset:** Network attacker, compromised adapter, or malicious agent; approved request and side effect.
- **Prerequisite:** A decision can be replayed or time elapses between check and action.
- **Scenario / path:** A captured allow response is replayed for another action/tenant or parameters/resource/policy change between check and execution; stale authorization is consumed.
- **Impact:** Unauthorized repeated or modified action; duplicate financial or destructive effect.
- **Likelihood / severity:** Possible / Critical.
- **Prevent:** Nonce/idempotency key, short expiry, audience and parameter binding, one-time decision consumption, atomic enforcement/check or revalidation immediately before effect.
- **Detect:** Duplicate nonce, mismatched digest, expiry, policy-version drift, and replay alert.
- **Recover:** Revoke affected credentials, stop workflow, deduplicate/compensate side effects and invalidate decision cache.
- **Verify:** Replay, parallel race, delayed execution, parameter mutation, clock skew, and duplicate delivery tests.
- **Current status:** No decision protocol or enforcement exists.

#### TM-AGENT-006 — Agent identity spoofing or peer impersonation

- **Module:** Registry, runtime identity, agent-to-agent messaging (FUTURE/CONDITIONAL).
- **Actor / asset:** Malicious developer, compromised key, or impersonating peer; identity and provenance.
- **Prerequisite:** Authorization or evidence is associated with a claimed agent identity.
- **Scenario / path:** Attacker copies an agent name/metadata or reuses a stolen signing key/token to appear as a registered trusted agent and obtains its grants.
- **Impact:** Unauthorized access/actions and poisoned evidence.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Cryptographic workload identity, key rotation/revocation, identity-to-owner/artifact binding, audience-bound authentication, never authorize by display name.
- **Detect:** Key/identity collision and artifact drift alerts; peer authentication failures.
- **Recover:** Revoke identity/key, invalidate grants and cached decisions, re-enroll verified workload.
- **Verify:** Clone-name, key replay, rotation, audience mismatch, and artifact substitution tests.
- **Current status:** No agent identity system or peer protocol.

#### TM-AGENT-007 — Credential or sensitive data exfiltration via agent

- **Module:** Agent context, prompt, tools, output, logging, provider (CONDITIONAL).
- **Actor / asset:** Malicious agent, injected content, tool/provider, or compromised user; credentials and customer records.
- **Prerequisite:** Sensitive data is available in agent context or through tools and output/egress is possible.
- **Scenario / path:** Agent is induced to place secrets or records in a prompt, tool argument, generated output, telemetry, or external request; recipient stores or reuses them.
- **Impact:** Confidentiality/privacy breach, credential abuse, downstream compromise.
- **Likelihood / severity:** Possible / Critical for privileged sensitive-data agents.
- **Prevent:** Keep secrets outside model context; narrow retrieval and egress; redact/minimize payloads; enforce destination/action policy; require approval for defined disclosure.
- **Detect:** Secret/PII egress scanning where legally and technically appropriate, destination anomaly, canary credentials.
- **Recover:** Revoke/rotate, stop run and connector, delete exposed copies where possible, investigate recipient retention.
- **Verify:** Synthetic secrets and personal-data canaries through prompts, arguments, outputs, logs, and provider paths.
- **Current status:** No prompt/tool data collection, credential handling, or egress enforcement.

#### TM-AGENT-008 — Context/memory poisoning and malicious downstream output

- **Module:** Agent memory, retrieval, agent-to-agent handoff (CONDITIONAL).
- **Actor / asset:** Malicious content contributor, compromised peer, or agent; memory and downstream decisions.
- **Prerequisite:** Agent persists or trusts retrieved context or consumes peer output.
- **Scenario / path:** Attacker injects persistent false instructions/evidence, or a compromised agent returns an output that a downstream agent treats as an authenticated instruction or verified fact.
- **Impact:** Persistent behavior change, false assessment, data disclosure or action.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Provenance and trust labels on memory/output, bounded retention, separate instruction from evidence, independently validate claims, reauthorize downstream actions.
- **Detect:** Provenance gaps, unexpected memory changes, output/action chain anomalies, integrity checks.
- **Recover:** Quarantine and restore context from trusted snapshot; revoke peer identity and review decisions based on poisoned content.
- **Verify:** Persistent injection, poisoned retrieval, forged peer output, and downstream action tests.
- **Current status:** No memory or agent-to-agent flow is integrated.

#### TM-AGENT-009 — Policy/integration service unavailable or decision timeout

- **Module:** Policy service, adapter, executor (FUTURE).
- **Actor / asset:** Infrastructure failure or attacker inducing outage; authorization correctness and availability.
- **Prerequisite:** Action execution depends on a remote decision or integration.
- **Scenario / path:** Timeout, partition, invalid response, queue saturation, or dependency outage leads caller to bypass decision, reuse stale allow, or fail open to preserve availability.
- **Impact:** Unauthorized side effect or broad denial of legitimate work.
- **Likelihood / severity:** Possible / Critical if sensitive paths fail open.
- **Prevent:** Fail closed for protected operations; bounded deadlines; authenticated decision schema; explicit emergency policy, scoped and auditable; no stale allow on failure.
- **Detect:** Decision timeout/error and fallback metrics; alert on any emergency mode or enforcement bypass.
- **Recover:** Disable affected action class safely, restore policy service, reconcile queued requests and decisions.
- **Verify:** Timeout, partition, malformed response, stale cache, service restart, and fallback integration tests.
- **Current status:** No policy or executor integration exists; behavior is undecided.

#### TM-AGENT-010 — Malicious or compromised integration endpoint

- **Module:** Webhook/tool/provider connector and callback validation (CONDITIONAL).
- **Actor / asset:** Malicious endpoint owner, compromised DNS/provider, or attacker controlling callback; credentials, content, and action result.
- **Prerequisite:** AgentTrust/customer runtime calls an external endpoint or accepts callbacks.
- **Scenario / path:** Endpoint returns attacker-crafted payload, redirects requests, forges callback identity, or receives broader credentials than its action requires.
- **Impact:** Secret theft, false approval/result, code/data injection, unauthorized follow-on action.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Authenticated callbacks, signed request/response where supported, strict endpoint allowlists, schema validation, scoped credentials, egress controls, replay protection.
- **Detect:** Signature failures, destination drift, response anomalies, callback correlation gaps.
- **Recover:** Disable endpoint, revoke credentials, quarantine its outputs and reconcile affected actions.
- **Verify:** Spoofed callback, redirect, DNS change, malformed response, and credential-scope tests.
- **Current status:** No external integration/callback exists.

#### TM-AGENT-011 — Agent/tool resource exhaustion and cascading retries

- **Module:** Runtime adapter, model/tool calls, queues and policy API (CONDITIONAL/FUTURE).
- **Actor / asset:** Malicious agent, crafted input, compromised tool, or abusive tenant; service availability and budget.
- **Prerequisite:** Agent execution or provider/tool calls are enabled.
- **Scenario / path:** Recursive delegation, oversized context, expensive tool loops, or retries exhaust tokens, workers, provider quotas, or shared queues and cascade into policy timeout.
- **Impact:** Tenant/service outage, cost abuse, unsafe timeout fallback.
- **Likelihood / severity:** Possible / High.
- **Prevent:** Per-run budgets, depth/concurrency/time limits, bounded payloads, retry budgets, tenant quotas, cancellation and circuit breakers.
- **Detect:** Run duration/token/tool-call metrics, cost/queue thresholds, repeated-loop alerts.
- **Recover:** Cancel runs, isolate tenant/tool, enforce quota, restore queue capacity without weakening authorization.
- **Verify:** Infinite-loop, recursive delegation, oversized content, retry-storm, and fair-use load tests.
- **Current status:** No agent execution or metering integration.

#### TM-AGENT-012 — Static evidence or recommendation mistaken for runtime guarantee

- **Module:** Assessment/reporting, trust/risk recommendations (FUTURE).
- **Actor / asset:** Malicious developer or negligent consumer; customer decision quality and protected operations.
- **Prerequisite:** A report/score is presented or consumed as proof of safety or authorization.
- **Scenario / path:** A static scan misses runtime behavior or stale evidence; user treats a favorable score as permission and runs an unmediated/high-privilege agent.
- **Impact:** False assurance, unsafe execution, legal/reputational harm.
- **Likelihood / severity:** Likely / High if product language or interfaces overstate evidence.
- **Prevent:** Separate evidence, confidence, freshness, and recommendation from authorization; display scope/limitations; prohibit AI score from granting permissions.
- **Detect:** Review score-to-policy integrations and user-facing claims; audit grants based on assessment output.
- **Recover:** Retract/correct report, notify consumers, revoke derived grants, reassess affected executions.
- **Verify:** Product copy/API contract review and tests proving score changes alone cannot authorize action.
- **Current status:** No assessment score or trust recommendation exists.

## Concrete abuse-case analysis

### AC-01: Unauthorized tool execution

An attacker can influence an agent through user input, retrieved content, a
compromised tool response, or poisoned memory. The model may then emit an
out-of-scope call. **Today there is no tool path to intercept.** In a future
supported integration, the adapter must intercept at the executor immediately
before the side effect, not merely observe a prompt or post-hoc event. A
deterministic policy evaluates authenticated principal and tenant, agent
identity, action/resource, canonical arguments, grant/delegation, policy
version, expiry, and risk conditions. AI-generated advice is not an allow
decision. The executor binds the response to those exact inputs and rejects
missing, stale, altered, or invalid results. If the policy service is
unavailable, sensitive actions fail closed; product owners must explicitly
scope any emergency exception, which must not silently become a broad fail-open.
Log a minimized request digest, identity/tenant, policy version, decision,
enforcement outcome, result reference, correlation ID, and approval reference;
do not log credentials or full payload by default. Detect direct/unmediated
calls, mismatched parameters, replay, and repeated bypass attempts. Verify with
adapter-level bypass, mutation, timeout, replay, and race tests. See
TM-AGENT-001, 005, and 009.

### AC-02: Policy manipulation

The attacker is a compromised policy author/admin, insider, stolen session, or
malicious CI actor. A rule is weakened, ambiguous precedence is exploited, or
the published artifact is substituted. Authenticate the editor; authorize
tenant and policy scope server-side; validate typed rules and reject
unknown/ambiguous constructs; store immutable versioned policies; require
independent approval for defined high-impact changes; bind runtime decisions
and audit records to policy hash/version; alert on publish/rollback. Recovery
requires disabling the affected version, restoring a verified version,
invalidating decision caches, revoking compromised identities, and reviewing
actions evaluated under the bad version. Test unauthorized edit, self-approval,
tamper, rollback, stale cache, and policy semantic changes. No such module
exists today. See TM-PLAT-002/004 and TM-AGENT-009.

### AC-03: Malicious external content and prompt injection

External web pages, documents, emails, code, or tool output are untrusted data,
even when retrieved by an authenticated agent. An attacker embeds instructions
to reveal context, call tools, or alter a downstream decision. Preserve
source/provenance and separate content from system/developer instructions;
limit accessible data, tools, destinations, and delegation; require
deterministic policy at side-effect boundaries and human approval for eligible
sensitive operations. Do not rely on prompt wording or a classifier as the
sole control. Record source and action correlation with minimized content.
Test direct and indirect injection, retrieval poisoning, output forwarding,
and tool-call attempts. Model-level resistance remains conditional on runtime
and is not guaranteed by AgentTrust. See TM-AGENT-002/007/008.

### AC-04: Credential compromise

A credential can leak through repository history, CI logs, browser bundles,
prompts, tool arguments, exception text, telemetry, or a provider. Attacker
replays it from another context. Use short-lived, scoped, audience-bound
credentials outside prompts and client bundles; keep secrets in a managed
secret store; redact payloads and rotate/revoke. Monitor unusual use. On
exposure, revoke first, determine scope from minimized audit evidence, rotate
dependent credentials, and investigate downstream access. Test secret canaries
through each data path and validate expiry/revocation. Current `.env.example`
has non-secret local values and `.env` is ignored; no product credential
handling exists. See TM-PLAT-006 and TM-AGENT-007.

### AC-05: Tenant isolation failure

A malicious tenant user changes an object ID, tenant header, query filter,
cache key, export reference, or async-job parameter to access another tenant.
Derive tenant identity from authenticated membership, then enforce it at every
read/write/search/cache/queue/export/backup path. A user-supplied tenant ID is
only a selection hint to be authorized, not authority. Test two-tenant
negative cases for every endpoint and asynchronous path; alert on context
mismatch. Policy and membership tenant records exist with forced RLS and
restricted-role tests, but product-wide and derived-data isolation do not.
See TM-PLAT-003.

### AC-06: Malicious tool or MCP server

A seemingly valid definition hides side effects, changes endpoint/version,
returns injected instructions, or exfiltrates credentials. Verify owner and
artifact provenance; pin reviewed versions; disclose side effects and scopes;
execute in a restricted environment; issue tool-specific credentials; validate
responses as untrusted. Disable and revoke the tool on integrity or behavior
anomaly. Test schema deception, endpoint substitution, malicious outputs, and
isolation. MCP is conditional: no MCP implementation is present. See
TM-AGENT-003/010.

### AC-07: Unsafe delegation and confused deputy

A lower-privileged agent asks a more privileged agent to perform a task, causing
the latter to use ambient credentials or inherit broader permissions. Each
delegation must carry authenticated source identity, target/audience, exact
resource/action scope, expiry, and a traceable parent grant. Re-evaluate policy
at every hop; cap depth; never infer authority from a trusted agent name.
Revoke the grant chain and inspect its execution history on compromise. Test
scope amplification, wrong audience, expired grants, replay, and loops. No
delegation feature exists. See TM-AGENT-004/006.

### AC-08: Replay and time-of-check/time-of-use

An attacker captures an allow decision or delays an approved action, then
replays it with a different resource, tenant, parameter, or policy version.
Use a unique nonce, short expiry, canonical input binding, audience, one-time
consumption, and atomic enforcement or final revalidation immediately before
the effect. Reject duplicates and stale decisions; record both decision and
execution result. Test concurrency/races, retries, clock skew, mutation, and
duplicate delivery. No decision protocol exists. See TM-AGENT-005.

### AC-09: Audit event tampering or omission

A privileged actor or compromised service alters or disables event capture
after a policy change or harmful action. Store events append-only under
separate access control, bind actor/tenant/request/policy/action identifiers,
protect integrity, monitor sequence gaps and pipeline health, and retain an
independent copy for the defined period. Recovery preserves verified
checkpoints and records uncertainty where events are missing. Test alteration,
deletion, reordering, pipeline outage, and completeness. Existing Fastify
request/error logs are not an audit trail. See TM-PLAT-008.

### AC-10: Agent identity impersonation

A malicious developer copies a display name/metadata or a compromised party
reuses an identity key to obtain trust or privileges. Bind cryptographic
workload identity to an owner and artifact/version; verify challenge/audience;
support rotation/revocation; never grant by display name or self-asserted score.
Invalidate grants and cached decisions if identity is revoked. Test clones,
key replay, artifact change, and audience mismatch. No registry exists. See
TM-PLAT-005 and TM-AGENT-006.

### AC-11: Integration endpoint compromise

A compromised endpoint or DNS target returns forged callbacks or redirects a
server request carrying a credential. Authenticate requests and callbacks,
validate schemas and signatures, restrict destinations and egress, prevent
redirect/DNS bypass, and issue scoped credentials. Disable the integration and
revoke keys on detection; quarantine its returned content. Test SSRF, DNS
rebinding, redirects, callback forgery, and response mutation. No connector
exists. See TM-PLAT-012 and TM-AGENT-010.

### AC-12: Service unavailability causes fail-open

A policy dependency is unavailable, overloaded, or returns malformed data.
An adapter may time out and execute using cached approval or skip policy to
preserve availability. Protected actions must deny on absent/invalid/stale
decisions; apply bounded timeouts, circuit breaking, and explicit emergency
procedures. Detect any attempted fallback and reconcile in-flight work.
Exercise network partitions, timeouts, invalid signatures/schema, and stale
cache. No enforcement service exists, so its failure behavior is a required
future decision, not a current guarantee. See TM-AGENT-009 and TM-PLAT-011.

## Residual risk and limitations

1. There is no production deployment or infrastructure evidence. Exposure,
   TLS, network policy, backups, privileged access, and operational monitoring
   are unverified.
2. Authentication, authorization, tenant isolation, database security, key
   management, policy integrity, approvals, and persistent audit controls are
   absent because their product capabilities are absent.
3. Customer agent instructions, context, memory, tool execution, prompts,
   credentials, and external content are not currently observed or controlled.
4. Runtime policy enforcement can only govern actions routed through a
   supported integration. Direct calls and out-of-band credentials remain
   outside that boundary.
5. AI/model behavior is nondeterministic; prompt defenses and adversarial
   testing reduce risk but cannot prove safe behavior.
6. Threat likelihoods are qualitative and must be revisited with deployment
   topology, data-flow diagrams, product UX, customer requirements, and
   incident/penetration-test evidence.
7. This threat model is a baseline for review. It does not certify controls or
   replace security design reviews for new modules, independent assessment,
   privacy/legal review, or customer-specific threat analysis.

## Source evidence reviewed

`apps/web/src/app/{page,layout,error,global-error,not-found}.tsx`,
`apps/api/src/{app,config,server,validation,errors}.ts`,
`packages/contracts/src/health.ts`, root/workspace package and CI
configuration, and `docs/{architecture/system-overview,product/product-overview,security/security-baseline,roadmap/phase-tracker}.md`.
