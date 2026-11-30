# Security baseline

This document summarizes the initial engineering safeguards and security
design direction. It is not a security certification, evidence of completed
controls, or a claim that AgentTrust is production-ready.

## Current safeguards and limits

- Keep credentials and private configuration out of source control. `.env` is
  ignored; `.env.example` contains non-secret local defaults only.
- Validate API host and port configuration at startup and fail explicitly on
  invalid values.
- Zod request validation returns generic errors and is used by tenant,
  membership, and protected policy read routes. Policy mutation request
  coverage remains unimplemented.
- Return stable generic not-found/internal-error responses. Unexpected API
  errors are logged with a request ID and error class; authorization and cookie
  headers are redacted.
- The initial web shell collects no user or agent information. The API exposes
  public `/health`, protected `/v1/me`, and authenticated tenant/membership
  routes; if an external OIDC issuer and database are not configured,
  protected routes fail closed as unavailable.
- When configured, the API verifies signed `at+jwt` tokens for its exact
  issuer/audience, resolves `(issuer, subject)` to an internal identity, and
  reads active memberships from PostgreSQL. Protected policy read routes invoke
  service authorization against current database membership and
  transaction-scoped row locks.
- Phase 1.5 protects explicit tenant creation and membership operations.
  Authentication alone does not create memberships, while an authenticated
  active identity may explicitly create a tenant and become its initial owner.
  Tenant creation and owner assignment are one PostgreSQL transaction;
  membership updates require revisions and append tenant-scoped lifecycle
  events. Public self-service creation still lacks a durable abuse control and
  must not be enabled without an explicit safe boundary.
- Workspace versions are pinned and CI installs using the lockfile. CI does
  not deploy.

These are narrow foundation safeguards. No external identity provider is
configured, and there is no session service, MFA/step-up, complete tenant
isolation across product stores, rate limiting, full security audit storage,
policy mutation API, agent registration, runtime interception, or production
deployment configuration. PostgreSQL identity
and membership tables have forced RLS and restricted-role integration tests;
this is not production tenant-security certification.
The pure deterministic policy evaluator is described in
[policy-engine-v1.md](../architecture/policy-engine-v1.md); its existence does
not authenticate callers or enforce actions. Hosting exposure and deployment
security are unverified.

## Security architecture direction

The [threat model](threat-model.md) documents current and future trust
boundaries, platform and agent-ecosystem threats, assets, actors, concrete
abuse cases, and residual risks. The [security requirements](security-requirements.md)
define testable capability gates with priorities, threat links, verification,
and roadmap phases. The [risk register](security-risk-register.md) records
inherent risks as open; proposed controls receive no mitigation credit until
implemented and verified.

Core design rules:

- Treat users, agents, tools, content, integrations, and network locations as
  untrusted until authenticated and authorized.
- Enforce tenant and resource boundaries server-side; use least privilege and
  deny-by-default semantics.
- Deterministic, versioned policy evaluation owns authorization for supported
  operations. AI-generated recommendations, risk scores, static scans, and
  simulations do not authorize actions.
- Claim runtime enforcement only for action paths that genuinely pass through
  an integrated and tested enforcement point. Protected actions must fail
  closed on missing, stale, invalid, or unavailable decisions.
- Minimize sensitive data collection, keep credentials out of prompts and
  logs, and design retention/deletion before collecting customer content.
- Preserve attributable, integrity-protected decision and administrative
  evidence without logging sensitive payloads by default.

## Remaining work

Every control for a future capability remains a design requirement until its
implementation and verification evidence are recorded. External provider
activation, provider-driven provisioning and invitations, session/MFA lifecycle, complete
tenant isolation, secret management, comprehensive audit, runtime enforcement,
incident response, backup/recovery, dependency vulnerability management,
privacy lifecycle controls, and production hardening require future design and
implementation. See the Phase 0.2 documents before starting the corresponding
product work.
