# Development phase tracker

Statuses reflect the repository as it exists today. A phase is not marked
complete until its scope is implemented and verified.

## Phase 0 subtask status

| Subtask                                                 | Status                                                  | Evidence / boundary                                                                                                                                                                                                                                                             |
| ------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Phase 0.1 — Repository foundation and engineering setup | FOUNDATION PRESENT; Phase 0 remains IN PROGRESS         | Workspace and basic web/API/contract foundation exist; this is not a production security implementation.                                                                                                                                                                        |
| Phase 0.2 — Security threat model and requirements      | DOCUMENTATION COMPLETE; security/product review pending | [Threat model](../security/threat-model.md), [requirements](../security/security-requirements.md), and [risk register](../security/security-risk-register.md) are documented. No controls beyond existing Phase 0.1 code were implemented or marked mitigated by this analysis. |

## Phase 1 subtask status

| Subtask                                                                | Status                                                              | Evidence / boundary                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Phase 1.1 — Policy domain model and deterministic evaluation engine    | COMPLETE                                                            | Pure evaluator, strict schemas, tests, and [policy-engine-v1 documentation](../architecture/policy-engine-v1.md) are present. No runtime enforcement exists.                                                                                                                                                                                                                                                                                                                               |
| Phase 1.2 — Policy lifecycle and trusted policy management             | DOMAIN FOUNDATION COMPLETE; production controls pending             | Separate management package, lifecycle state/version model, authorization and repository ports, test-only atomic in-memory adapter, projection, and lifecycle tests were established. PostgreSQL persistence is covered by Phase 1.3. See [policy-lifecycle-v1](../architecture/policy-lifecycle-v1.md).                                                                                                                                                                                   |
| Phase 1.3 — PostgreSQL persistence adapter and transactional integrity | PERSISTENCE FOUNDATION COMPLETE; identity foundation added in 1.4   | `@agenttrust/policy-postgres`, SQL migration tracking/constraints, forced RLS, atomic event triggers, and real PostgreSQL integration tests are present. Phase 1.4 adds identity and membership tables; production operations, external provider configuration, and runtime enforcement remain out of scope. See [policy-postgres-v1](../architecture/policy-postgres-v1.md).                                                                                                              |
| Phase 1.4 — Trusted identity, tenant membership, and authorization     | IDENTITY FOUNDATION COMPLETE; provider and product controls pending | `@agenttrust/identity` verifies configured OIDC access tokens, maps exact issuer/subject identities, and resolves database-backed memberships. Protected `/v1/me` and transaction-bound policy membership authorization have unit and real PostgreSQL integration coverage. No provider, membership provisioning, policy CRUD API, MFA/session service, or runtime enforcement is configured. See [identity-tenant-authorization-v1](../architecture/identity-tenant-authorization-v1.md). |
| Phase 1.5 — Tenant onboarding and membership provisioning              | ONBOARDING FOUNDATION IMPLEMENTED; invitations and UI pending       | Authenticated tenant creation, initial owner assignment, protected tenant/membership routes, role matrices, lifecycle transitions, PostgreSQL events and RLS are implemented. No email invitation delivery, UI, custom IAM, public policy CRUD or runtime enforcement exists.                                                                                                                                                                                                              |

| Phase    | Name                                       | Status      |
| -------- | ------------------------------------------ | ----------- |
| Phase 0  | Product & Engineering Foundation           | IN PROGRESS |
| Phase 1  | Security Core & Policy Engine              | IN PROGRESS |
| Phase 2  | Developer Experience & Runtime Integration | NOT STARTED |
| Phase 3  | Agent Inventory, Evidence & Assessment     | NOT STARTED |
| Phase 4  | Audit, Monitoring & Approval Workflows     | NOT STARTED |
| Phase 5  | Attack Lab & Security Benchmark            | NOT STARTED |
| Phase 6  | Web Console & SaaS Control Plane           | NOT STARTED |
| Phase 7  | Commercial Developer Release               | NOT STARTED |
| Phase 8  | Team & Business Governance                 | NOT STARTED |
| Phase 9  | Enterprise Capabilities                    | NOT STARTED |
| Phase 10 | Production Hardening & Scale               | NOT STARTED |
| Phase 11 | Growth & Ecosystem Expansion               | NOT STARTED |
