# Product overview

AgentTrust is security and governance infrastructure for AI agents, developed
by Meta Infinium. Its product direction is to help developers and organizations
discover agents safely, establish evidence about identity and provenance,
understand capabilities and permissions, assess security, and govern delegated
execution.

## Intended users

- Developers building, integrating, or operating AI agents.
- Teams responsible for agent access, security, and operational governance.
- Organizations that need evidence, policy enforcement, oversight, and audit
  capabilities as agent use grows.

## Intended capabilities

The product roadmap includes agent registration and evidence, deterministic
policy evaluation, runtime integrations, permissions and consent, monitoring
and audit trails, adversarial testing, and developer and organizational
interfaces. These are product goals, not claims about current implementation.

## Current boundary

The repository is at the security-core foundation stage. It currently
provides a web application shell, API health and authenticated identity and
tenant/membership routes, internal identity and tenant/membership persistence,
a deterministic policy evaluator, policy lifecycle management, and PostgreSQL
policy persistence. Protected policy read APIs expose tenant-scoped summaries,
versions, and lifecycle events; policy mutation APIs remain unimplemented.
The evaluator and lifecycle store do not enforce agent/tool actions. The
repository does not yet assess agents, store agent records, or provide a
production control plane.
